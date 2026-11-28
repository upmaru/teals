#!/usr/bin/env bash
# Runs every fuzz target for FUZZ_SECONDS each (default 60) and fails on the
# first crash, which cargo-fuzz saves under fuzz/artifacts/<target>/.
#
# CI runs this bounded on every change; before a release, run it for an hour
# per target: FUZZ_SECONDS=3600 mise run fuzz (or the CI workflow's manual
# dispatch with fuzz_seconds).
#
# cargo-fuzz needs a nightly toolchain. CI pins nightly-2026-11-28; set
# TEALS_FUZZ_TOOLCHAIN to use another one locally.
set -euo pipefail

cd "$(dirname "$0")/.."
toolchain="${TEALS_FUZZ_TOOLCHAIN:-nightly-2026-11-28}"
seconds="${FUZZ_SECONDS:-60}"

for target in der handshake session; do
  echo "== $target for ${seconds}s"
  # -O: no global debug assertions; Cargo.toml turns them on for our crates.
  cargo "+$toolchain" fuzz run -O "$target" -- -max_total_time="$seconds"
done
