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

# GATE PROTOTYPE (design decision 5): the bundled AWS-LC only, built with the
# cc builder; fail rather than use CMake or a system AWS-LC.
export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0
cargo build --manifest-path native/teals_nif/Cargo.toml --locked --release \
  --package teals_nif --target "$target"

name="libteals_nif-v$version-nif-$nif_version-$target.so"
mkdir -p "$out"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
cp "native/teals_nif/target/$target/release/$built" "$staging/$name"

if [[ "$target" == *-linux-gnu ]]; then
  glibc="$(objdump -T "$staging/$name" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1)"
  echo "$name needs $glibc"
  echo "exported dynamic symbols:"
  nm -D --defined-only "$staging/$name" | awk '{print $NF}' | sort
  echo "AWS-LC symbols in the dynamic table: $(objdump -T "$staging/$name" | grep -ci 'aws_lc\|EVP_\|SSL_' || true)"
fi

tar -czf "$out/$name.tar.gz" -C "$staging" "$name"
echo "$out/$name.tar.gz"
