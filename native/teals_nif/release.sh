#!/usr/bin/env bash
# Builds the release NIF for one target of design decision 12 and packs it as
# rustler_precompiled downloads it:
#
#   OUT/libteals_nif-v<version>-nif-<nif version>-<target>.so.tar.gz
#
# holding the stripped library under that name without .tar.gz. Builds with
# the release profile and no features, so the test-panic NIF is never in a
# release. On Linux it prints the newest glibc symbol version the library
# needs, the oldest glibc it loads on.
#
#   native/teals_nif/release.sh TARGET [OUT]
#
# OUT defaults to native/teals_nif/target/release-artifacts.
set -euo pipefail

cd "$(dirname "$0")/../.."
target="$1"
out="${2:-native/teals_nif/target/release-artifacts}"

# As in lib/teals/native.ex: rustler_precompiled names the artifact after the
# Mix version and the NIF version, and the Rustler crate's default NIF version
# (2.15) loads on any BEAM with 2.17, the oldest Elixir 1.19 supports.
version="$(sed -n 's/^  @version "\(.*\)"$/\1/p' mix.exs)"
nif_version="2.17"
[ -n "$version" ] || { echo "no @version in mix.exs" >&2; exit 1; }

case "$target" in
  *-apple-darwin) built=libteals_nif.dylib ;;
  *-linux-gnu) built=libteals_nif.so ;;
  *) echo "not a release target: $target" >&2; exit 1 ;;
esac

# Link the bundled static library with the cc builder.
export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0 AWS_LC_SYS_STATIC=1

build=(cargo rustc --manifest-path native/teals_nif/Cargo.toml --locked --release
  --package teals_nif --target "$target")
if [[ "$target" == *-linux-gnu ]]; then
  # GNU ld on arm64 can turn an absolute-zero GOT entry into a relocation
  # to the NIF's load address. Pin the Rust toolchain's LLD for this link.
  lld_dir="$(rustc --print sysroot)/lib/rustlib/$target/bin/gcc-ld"
  if [[ ! -x "$lld_dir/ld.lld" ]]; then
    echo "Missing Rust toolchain linker: $lld_dir/ld.lld" >&2
    exit 1
  fi
  # These weak references select optional allocator overrides in AWS-LC.
  # Resolve them to null locally so AWS-LC uses its own allocator path.
  build+=(--
    "-Clink-arg=-B$lld_dir/"
    "-Clink-arg=-fuse-ld=lld"
    "-Clink-arg=-Wl,--defsym=OPENSSL_memory_alloc=0"
    "-Clink-arg=-Wl,--defsym=OPENSSL_memory_realloc=0"
    "-Clink-arg=-Wl,--defsym=OPENSSL_memory_free=0"
    "-Clink-arg=-Wl,--defsym=OPENSSL_memory_get_size=0")
fi
"${build[@]}"

name="libteals_nif-v$version-nif-$nif_version-$target.so"
mkdir -p "$out"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
cp "native/teals_nif/target/$target/release/$built" "$staging/$name"

if [[ "$target" == *-linux-gnu ]]; then
  symbols="$(objdump -T "$staging/$name")"
  allocator_imports="$(awk '/[[:space:]]\*UND\*[[:space:]]/ && $NF ~ /^OPENSSL_memory_/ { print }' <<<"$symbols")"
  if [[ -n "$allocator_imports" ]]; then
    echo "Unresolved AWS-LC allocator hooks in $name:" >&2
    echo "$allocator_imports" >&2
    exit 1
  fi
  echo "$name has no unresolved AWS-LC allocator hooks (objdump -T)"
  glibc="$(grep -o 'GLIBC_[0-9.]*' <<<"$symbols" | sort -uV | tail -n 1)"
  echo "$name needs $glibc"
  exports="$(nm -D --defined-only "$staging/$name" | awk 'NF { print $NF }' | sort)"
else
  exports="$(nm -gUj "$staging/$name" | sed 's/^_//' | sort)"
fi
printf 'Defined dynamic symbols in %s:\n%s\n' "$name" "$exports"
unexpected="$(awk 'NF && $0 !~ /^(nif_init|teals_nif_nif_init)$/ { print }' <<<"$exports")"
if [[ -n "$unexpected" ]]; then
  printf 'Unexpected exports in %s:\n%s\n' "$name" "$unexpected" >&2
  exit 1
fi

tar -czf "$out/$name.tar.gz" -C "$staging" "$name"
echo "$out/$name.tar.gz"
