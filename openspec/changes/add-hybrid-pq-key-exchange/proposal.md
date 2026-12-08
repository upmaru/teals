## Why

teals negotiates only classical key exchange. Its rustls configuration uses
the `ring` provider, which offers X25519, P-256 and P-384 and no ML-KEM, so
traffic recorded today could be decrypted by a future quantum computer
("harvest now, decrypt later"). The gateway's own clients already ask for
more: the Incus and Docker CLIs are Go programs, and Go 1.24 and later offer
the hybrid group `X25519MLKEM768` first by default, as do current Chrome,
Firefox and Safari. The server is the only side that is missing.

Hybrid key exchange pairs X25519 with ML-KEM-768. The session stays at least
as strong as X25519 alone even if ML-KEM turns out to be weak. Certificates
and signatures stay classical: this change protects confidentiality, not
authentication.

## What Changes

- The server offers `X25519MLKEM768` (TLS codepoint 0x11EC) beside its
  current X25519, P-256 and P-384, in TLS 1.3 only, as today.
- The client's preference picks the group, as it does today. A client that
  lists the hybrid first gets it. A client that lists only classical groups,
  or lists them first (OTP 27 and OTP 28 `ssl` by default, Go before 1.24),
  gets a classical group with no extra round trip.
- The crypto provider moves from `ring` to `aws-lc-rs`, the rustls provider
  that ships ML-KEM. This is the maintainer's decision. teals sets the key
  exchange groups and signature algorithms explicitly rather than taking
  the provider's defaults. The rejected alternatives are recorded in the
  design: keeping `ring` with our own hybrid group built on a pure-Rust
  ML-KEM crate, which would put key-exchange cryptography into this
  repository, and deferring.
- The key types teals accepts stay as decision 7 of
  `add-half-close-tls-server` documents them: RSA identities of 2048 to
  4096 bits, no P-521, and the same client keys in `:request` mode. The new
  provider could accept more, so teals pins the old set. Widening it is left
  to its own change.
- No new `Teals.config/1` option. The group set is fixed and documented.
- Build and checks: release builds link the bundled AWS-LC statically and
  reject Linux artifacts with unresolved AWS-LC allocator hooks. The ASan
  run verifies the AWS-LC archive linked into each test build before either
  suite starts. The fuzz workspace drives the hybrid handshake. cargo-deny
  covers the new crates.
- The initial provider gates precede implementation. The final build must
  pass the release, ASan, fuzzing and cargo-deny checks, including allocator
  isolation on both Linux targets, before it ships.

Not in this change: post-quantum signatures or certificates (ML-DSA),
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` or pure ML-KEM groups, a FIPS
build, TLS 1.2, wider key types (P-521, RSA over 4096 bits), and any API
that reports the negotiated group.

## Capabilities

### New Capabilities

- `tls-key-exchange`: which key exchange groups the server offers, how one
  is chosen, and that the set is fixed.

### Modified Capabilities

- `native-packaging`: the crypto library's native code is built into the
  artifact and checked like ours. This delta adds release and verification
  requirements. The existing "Native input is fuzzed and sanitized"
  requirement in the active `add-half-close-tls-server` change refers to the
  TLS provider's C code so it applies across the provider switch.

`tls-server` keeps its requirements: the key table and client certificate
modes do not change.

## Impact

- Native dependencies: `ring` leaves the build. `aws-lc-rs` and `aws-lc-sys`
  (AWS-LC, C and assembly) come in, plus the build-only crates `cmake`,
  `dunce`, `fs_extra`, `jobserver` and `pkg-config`. This is about
  1.4 MB more per stripped library (measured on macOS arm64) and a longer
  cold build.
- Source builds on targets without AWS-LC's pre-generated bindings (outside
  the three release targets, Intel macOS and musl Linux) need CMake and
  libclang, where `ring` needed only a C compiler.
- Code: `native/teals_nif/core` (`Cargo.toml`, `config.rs`, the Rust tests in
  `session.rs`, the comment in `der.rs`), `core/fuzz`, `release.sh`, `asan.sh`,
  `deny.toml` comments, CI comments, the Go interoperability client's
  checks, README and CHANGELOG.
- The maintainer follows AWS-LC and `aws-lc-rs` security advisories
  instead of `ring`'s.
- No Elixir API change and no consumer change. Clients that do not offer the
  hybrid see no difference.
