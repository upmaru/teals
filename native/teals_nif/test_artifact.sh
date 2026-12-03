#!/usr/bin/env bash
# Runs the Elixir test suite against a release artifact that release.sh packed:
# the stripped library a consumer downloads, loaded as it is.
#
#   native/teals_nif/test_artifact.sh ARTIFACT CHECKSUMS
#
# ARTIFACT must be built for this host. CHECKSUMS is the file checksums.sh
# wrote, and it must list ARTIFACT with its SHA-256, as a consumer's build
# requires. config/config.exs loads priv/artifact in MIX_ENV=artifact and builds
# nothing. The test-panic case is left out, and a test checks that the
# artifact really lacks that NIF.
set -euo pipefail

name="$(basename "$1")"
artifact="$(cd "$(dirname "$1")" && pwd)/$name"
checksums="$2"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64) target=aarch64-unknown-linux-gnu ;;
  *) echo "test_artifact.sh: no release target for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac
case "$name" in
  *"-$target.so.tar.gz") ;;
  *) echo "test_artifact.sh: $name is not for this host ($target)" >&2; exit 1 ;;
esac

if command -v sha256sum > /dev/null; then sha=(sha256sum); else sha=(shasum -a 256); fi
sum="$("${sha[@]}" "$artifact" | cut -d ' ' -f 1)"
if ! grep -qF "\"$name\" => \"sha256:$sum\"," "$checksums"; then
  echo "test_artifact.sh: $checksums does not list $name with SHA-256 $sum" >&2
  exit 1
fi

cd "$(dirname "$0")/../.."
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
tar -xzf "$artifact" -C "$staging"
library="${name%.tar.gz}"
# The archive holds the library alone, the file rustler_precompiled extracts.
if [ ! -f "$staging/$library" ] || [ "$(find "$staging" -mindepth 1 | wc -l)" -ne 1 ]; then
  echo "test_artifact.sh: $name does not hold $library alone" >&2
  exit 1
fi
mkdir -p priv/artifact
cp "$staging/$library" priv/artifact/teals_nif.so
echo "== $name (sha256:$sum)"

export MIX_ENV=artifact
mix compile --warnings-as-errors
echo "== Elixir tests with the release artifact"
mix test --warnings-as-errors
