#!/usr/bin/env bash
# Runs the teals_core Rust tests and the Elixir test suite against code built
# with AddressSanitizer: Rust and ring's C code alike. Any report fails the
# run.
#
# Needs a nightly toolchain and clang. CI pins nightly-2026-11-28; set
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
# ring's C code, compiled by clang. The guard would tie it to that clang's own
# runtime (Apple clang names its own); the runtimes share one ABI.
export "CC_$target_env=$clang"
export "CFLAGS_$target_env=-fsanitize=address -fno-omit-frame-pointer -mllvm -asan-guard-against-version-mismatch=0"
# Symbols and line numbers in reports.
export CARGO_PROFILE_RELEASE_STRIP=false
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only

echo "== teals_core tests under ASan ($target)"
cargo "+$toolchain" test --manifest-path native/teals_nif/Cargo.toml --locked \
  -p teals_core --target "$target"

echo "== NIF under ASan"
# The NIF crate's own globals stay uninstrumented: on macOS the linker rejects
# the registration table Rustler places among module initializers once ASan
# pads it. The engine, rustls and ring keep every check.
cargo "+$toolchain" rustc --manifest-path native/teals_nif/Cargo.toml --locked \
  --release -p teals_nif --features test-panic --target "$target" \
  -- -Cllvm-args=-asan-globals=0
# GATE PROTOTYPE (design decision 6): AWS-LC's C code must be instrumented.
for archive in $(find "$CARGO_TARGET_DIR/$target" -name 'libaws_lc*crypto.a'); do
  refs="$(nm -u "$archive" | grep -c __asan_report || true)"
  echo "$archive: $refs __asan_report references"
  [ "$refs" -gt 0 ] || { echo "asan.sh: AWS-LC is not instrumented" >&2; exit 1; }
done
mkdir -p priv/asan
lib="$CARGO_TARGET_DIR/$target/release/libteals_nif"
if [ -e "$lib.dylib" ]; then cp "$lib.dylib" priv/asan/teals_nif.so; else cp "$lib.so" priv/asan/teals_nif.so; fi

# config/config.exs loads priv/asan in this environment. Compile before the
# runtime is preloaded so Mix's own tools run without it; the BEAM leaves
# memory to the OS at exit, so leak checks stay off there.
export MIX_ENV=asan
mix compile --warnings-as-errors
echo "== Elixir tests with the ASan NIF"
ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:$ASAN_OPTIONS}" \
  ELIXIR_ERL_OPTIONS="-env $preload $runtime${ELIXIR_ERL_OPTIONS:+ $ELIXIR_ERL_OPTIONS}" \
  mix test --warnings-as-errors
