# Project instructions

teals is a pure Elixir library (`:teals`) with a Rust NIF: a TLS 1.3 server
socket, built on rustls, that keeps half-close, plus a Ranch transport and a
Cowboy stream handler. Keep it a library: no application callback, listener,
process or state may start merely because a host loads or starts the
dependency. Ranch and Cowboy stay optional dependencies.

Native code rules: the crates forbid `unsafe` code of their own, perform no I/O
(Elixir owns the socket), bound the work in one call on a normal scheduler,
run handshake input on dirty CPU schedulers, and build with
`panic = "unwind"` in every profile. The TLS engine lives in `teals_core`,
which has no Rustler so its tests and fuzz targets link without the BEAM;
`teals_nif` only wraps it. Key material stays inside the NIF's configuration
handle. Only TLS 1.3 is offered.

Use OpenSpec for behaviour changes and validate planning before
implementation. The active change is `add-half-close-tls-server`; keep its
tasks truthful, and distinguish prototype or gate evidence from tests of this
library. This repository is public: keep local paths, private hostnames and
private project details out of its files.

Use the pinned tools: `mise trust && mise install` for Erlang, Elixir, Go
and OpenSpec; rustup reads `rust-toolchain.toml`. `mise run setup` fetches
dependencies and `mise run check` is the canonical check (formatting, compile
with warnings as errors, Credo, `cargo fmt` and `clippy`, `gofmt` and `go vet`
for the Go test client, tests, OpenSpec).
Do not commit ignored `_build`, `deps`, `native/teals_nif/target` or
`priv/native` outputs.

Use Git Flow: `main` is released history, `develop` is integration,
`feature/*` starts from `develop`, `release/*` starts from `develop` and
finishes into both, and `hotfix/*` starts from `main` and finishes into both.
Do not push, finish or merge branches, tag, create releases or publish
packages without the maintainer's authorization. Pushing a `v*` tag publishes:
`release.yml` publishes the GitHub release with the precompiled NIFs, then the
Hex package through the upmaru organization's workload identity (environment
`release`), which an owner approves on Hex. Every pull request opened by a bot or automated
agent must be created as a draft (for example, `gh pr create --draft`) and
remain a draft until a human marks it ready for review. Bots and agents must
never mark any pull request ready for review.
