#!/usr/bin/env bash
# Runs every fuzz target for FUZZ_SECONDS each (default 60) and fails on the
# first crash, which cargo-fuzz saves under fuzz/artifacts/<target>/.
#
# CI runs this bounded on every change; before a release, run it for an hour
# per target: FUZZ_SECONDS=3600 mise run fuzz (or the CI workflow's manual
# dispatch with fuzz_seconds).
#
# cargo-fuzz needs a nightly toolchain. CI pins nightly-2026-11-28; set
# TEALS_NIGHTLY to use another one locally.
set -euo pipefail

cd "$(dirname "$0")/.."
toolchain="${TEALS_NIGHTLY:-nightly-2026-11-28}"
seconds="${FUZZ_SECONDS:-60}"

mkdir -p fuzz/corpus/handshake
seed="$(mktemp fuzz/corpus/handshake/.hybrid.XXXXXX)"
trap 'rm -f "$seed"' EXIT
cargo "+$toolchain" run --locked --quiet --manifest-path fuzz/Cargo.toml \
  --example hybrid_client_hello > "$seed"
mv "$seed" fuzz/corpus/handshake/teals-hybrid-client-hello

for target in der handshake session; do
  echo "== $target for ${seconds}s"
  # -O: no global debug assertions; Cargo.toml turns them on for our crates.
  cargo "+$toolchain" fuzz run -O "$target" -- -max_total_time="$seconds"
done
