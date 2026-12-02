#!/usr/bin/env bash
# Writes the checksum file rustler_precompiled reads, for the artifacts that
# release.sh packed into DIR, in the form `mix rustler_precompiled.download`
# writes it:
#
#   native/teals_nif/checksums.sh DIR > checksum-Elixir.Teals.Native.exs
#
# A consumer's build accepts a downloaded artifact only if its SHA-256 is in
# this file, which the Hex package carries.
set -euo pipefail

dir="$1"
shopt -s nullglob
artifacts=("$dir"/*.so.tar.gz)
[ "${#artifacts[@]}" -gt 0 ] || { echo "no artifacts in $dir" >&2; exit 1; }

if command -v sha256sum > /dev/null; then sha=(sha256sum); else sha=(shasum -a 256); fi

echo "%{"
for path in "${artifacts[@]}"; do
  sum="$("${sha[@]}" "$path" | cut -d ' ' -f 1)"
  echo "  \"$(basename "$path")\" => \"sha256:$sum\","
done | LC_ALL=C sort
echo "}"
