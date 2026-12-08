#!/usr/bin/env bash
# Runs the teals_core Rust tests and the Elixir test suite against code built
# with AddressSanitizer: Rust and AWS-LC's C code alike. Any report fails the
# run.
#
# Needs a nightly toolchain, clang and jq. CI pins nightly-2026-11-28; set
# TEALS_NIGHTLY to use another one locally, and TEALS_ASAN_CLANG to name
# another clang. On Linux the BEAM loads that clang's shared ASan runtime; on
# macOS it loads the toolchain's own.
set -euo pipefail

cd "$(dirname "$0")/../.."
toolchain="${TEALS_NIGHTLY:-nightly-2026-11-28}"
clang="${TEALS_ASAN_CLANG:-clang}"
target="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')"
target_env="${target//-/_}"

case "$target" in
  *-apple-darwin)
    runtime="$(rustc "+$toolchain" --print sysroot)/lib/rustlib/$target/lib/librustc-nightly_rt.asan.dylib"
    preload=DYLD_INSERT_LIBRARIES
    ;;
  *-linux-gnu)
    # Rust links its ASan runtime into executables only; a NIF needs one
    # loaded into the BEAM before it.
    runtime_dir="$("$clang" -print-runtime-dir)"
    runtime="$runtime_dir/libclang_rt.asan-${target%%-*}.so"
    [ -e "$runtime" ] || runtime="$runtime_dir/libclang_rt.asan.so"
    preload=LD_PRELOAD
    ;;
  *)
    echo "asan.sh: unsupported host $target" >&2
    exit 1
    ;;
esac
if [ ! -e "$runtime" ]; then
  echo "asan.sh: no ASan runtime at $runtime" >&2
  exit 1
fi

# An explicit --target keeps the sanitizer out of build scripts and proc
# macros, and a separate target directory keeps nightly builds apart from the
# pinned toolchain's.
export CARGO_TARGET_DIR="$PWD/native/teals_nif/target/asan"
export RUSTFLAGS="-Zsanitizer=address"
# AWS-LC's C code, compiled by clang. The guard would tie it to that clang's own
# runtime (Apple clang names its own); the runtimes share one ABI.
export "CC_$target_env=$clang"
export "CFLAGS_$target_env=-fsanitize=address -fno-omit-frame-pointer -mllvm -asan-guard-against-version-mismatch=0"
# Symbols and line numbers in reports.
export CARGO_PROFILE_RELEASE_STRIP=false
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only

export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0 AWS_LC_SYS_STATIC=1
builds="$(mktemp -d)"
trap 'rm -rf "$builds"' EXIT

echo "== Build teals_core tests under ASan ($target)"
cargo "+$toolchain" test --manifest-path native/teals_nif/Cargo.toml --locked \
  -p teals_core --target "$target" --no-run --message-format=json-render-diagnostics > "$builds/core.json"

echo "== Build NIF under ASan"
# The NIF crate's own globals stay uninstrumented: on macOS the linker rejects
# the registration table Rustler places among module initializers once ASan
# pads it. The engine, rustls and AWS-LC keep every check.
cargo "+$toolchain" rustc --manifest-path native/teals_nif/Cargo.toml --locked \
  --release -p teals_nif --features test-panic --target "$target" \
  --message-format=json-render-diagnostics > "$builds/nif.json" \
  -- -Cllvm-args=-asan-globals=0

# Take the archive name and directory from the linked library and search path
# Cargo reports for this invocation, including on cached builds.
check_aws_lc() {
  local label="$1" messages="$2" archive symbols
  if ! archive="$(jq -ers '
    [ .[] | select(.reason == "build-script-executed" and (.package_id | contains("#aws-lc-sys@")))
      | select(. as $script | .linked_paths | index("native=" + $script.out_dir))
      | .out_dir as $dir
      | .linked_libs[]
      | capture("^static(:[^=]+)?=(?<name>aws_lc_[a-zA-Z0-9_]+_crypto)$")
      | "\($dir)/lib\(.name).a" ]
    | if length == 1 then .[0] else empty end
  ' "$messages")"; then
    echo "asan.sh: cannot identify the linked AWS-LC archive for $label" >&2
    return 1
  fi
  if [[ ! -f "$archive" ]]; then
    echo "asan.sh: linked AWS-LC archive is missing for $label: $archive" >&2
    return 1
  fi
  symbols="$(nm -u "$archive")" || return 1
  if ! grep -q '__asan_report' <<<"$symbols"; then
    echo "asan.sh: linked AWS-LC archive lacks ASan instrumentation for $label: $archive" >&2
    return 1
  fi
  echo "Verified ASan instrumentation in the AWS-LC archive for $label: $archive"
}

check_aws_lc "teals_core" "$builds/core.json"
check_aws_lc "teals_nif" "$builds/nif.json"
test_binary="$(jq -ers '
  [.[] | select(.reason == "compiler-artifact" and .target.name == "teals_core" and .profile.test)
       | .executable | strings]
  | if length == 1 then .[0] else empty end
' "$builds/core.json")"
lib="$(jq -ers '
  [.[] | select(.reason == "compiler-artifact" and .target.name == "teals_nif")
       | .filenames[] | select(endswith(".dylib") or endswith(".so"))]
  | if length == 1 then .[0] else empty end
' "$builds/nif.json")"

echo "== teals_core tests under ASan ($target)"
"$test_binary"

mkdir -p priv/asan
cp "$lib" priv/asan/teals_nif.so

# config/config.exs loads priv/asan in this environment. Compile before the
# runtime is preloaded so Mix's own tools run without it; the BEAM leaves
# memory to the OS at exit, so leak checks stay off there.
export MIX_ENV=asan
mix compile --warnings-as-errors
echo "== Elixir tests with the ASan NIF"
ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:$ASAN_OPTIONS}" \
  ELIXIR_ERL_OPTIONS="-env $preload $runtime${ELIXIR_ERL_OPTIONS:+ $ELIXIR_ERL_OPTIONS}" \
  mix test --warnings-as-errors
