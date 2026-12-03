## 1. Gates before building

The maintainer chose the `aws_lc_rs` provider. The planning evidence in
design.md comes from a scratch project on macOS arm64, not from this
library. These gates run the real build with `aws_lc_rs` on a throwaway
commit of this branch, with only the `core/Cargo.toml` feature changed. If
any of them fails, record why here and bring it to the maintainer before
building further.

- [ ] 1.1 Release targets: run `.github/workflows/release.yml` on a draft pull request. All three targets build, and the job log shows aws-lc-sys used its `cc` builder, not CMake. Record each artifact's size against the `ring` build, and the newest `GLIBC_` version `release.sh` prints for each Linux artifact (today `GLIBC_2.34`; at most 2.35 on the Ubuntu 22.04 runners). The `test` job passes on each target's runner.
- [ ] 1.2 ASan: on the same commit, `mise run asan` passes in CI on `ubuntu-24.04` (clang 18) and `macos-15`, and `nm` shows `__asan_report` references in the AWS-LC static library under `native/teals_nif/target/asan`. If Linux fails or the library is not instrumented, try `AWS_LC_SYS_SANITIZER=asan` with CMake installed in the job, and record which route works.
- [ ] 1.3 Fuzzing: `cargo fuzz build` of `der`, `handshake` and `session` succeeds on the pinned nightly on Linux, and `mise run fuzz` passes with the default 60 s per target.
- [ ] 1.4 cargo-deny: `mise run deny` passes for both lockfiles with today's `deny.toml`. Record any warning it adds.

## 2. Provider switch

- [ ] 2.1 `native/teals_nif/core/Cargo.toml`: replace the `ring` feature with `aws_lc_rs`, giving `features = ["aws_lc_rs", "std"]` with `default-features = false`, and leave `prefer-post-quantum` off (design decision 2). Update both lockfiles (`Cargo.lock` and `core/fuzz/Cargo.lock`). Verify: `cargo tree -e features -i rustls` shows no `prefer-post-quantum`, `cargo tree -i ring` prints nothing for either workspace, and `cargo tree -i aws-lc-sys` shows it under rustls only.
- [ ] 2.2 `config.rs`: replace `rustls::crypto::ring::default_provider()` with one `CryptoProvider` built from `rustls::crypto::aws_lc_rs::default_provider()`. Set `kx_groups` to exactly `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`, and `signature_verification_algorithms` to teals's fixed table of the 14 algorithms `ring` verifies (design decision 3). Use it for the server, `AnyCertificate` and `WebPkiClientVerifier`. Verify: a Rust test asserts the group list, and that the advertised verify schemes equal the previous `ring` list.
- [ ] 2.3 Key limits: decision 7 of `add-half-close-tls-server` documents RSA identities of 2048 to 4096 bits and no P-521 as `ring`'s limits. With `aws-lc-rs` they become teals's own choice, kept as they are (design decision 3). The existing Rust and Elixir tests pass unmodified: identities with P-521, RSA-1024 or RSA-8192 refused; `:request` clients with P-521 or RSA-PSS keys sent as no certificate; RSA-8192 clients accepted. Reword the `der.rs` comment on `server_supported` from `ring`'s limits to the key table. Verify: `mix test` and `cargo test -p teals_core`.
- [ ] 2.4 `session.rs` test clients: replace their `ring::default_provider()` with `aws_lc_rs`. Add Rust tests with a rustls client:
  - the hybrid when the client prefers it (`negotiated_key_exchange_group` is `X25519MLKEM768`, handshake kind `Full`);
  - X25519 when it lists X25519 first (`Full`);
  - a HelloRetryRequest, then the hybrid, when it lists the hybrid first and sends only an X25519 share;
  - a hybrid-only client;
  - secp256r1 and secp384r1 clients;
  - no group in common failing with an alert.

  Verify: `cargo test -p teals_core`.
- [ ] 2.5 Corrupted hybrid key share: a Rust test sends a ClientHello whose `X25519MLKEM768` share is truncated, too long, or carries an invalid encapsulation key. The session fails with an alert and an error, no panic, and the later calls behave as after any failed handshake. Verify: `cargo test -p teals_core`.
- [ ] 2.6 Elixir: `Teals.config/1` with a `:key_exchange` or `:groups` option returns `{:error, {:unknown_option, name}}`. Document the supported groups in `Teals.config/1` and the README. Verify: `mix test`, and `mix docs` with no warnings.

## 3. Build, sanitizer, fuzzing and dependency checks

- [ ] 3.1 C toolchain for release builds. AWS-LC needs a C compiler on every release target, as `ring` did; the macOS 15 and Ubuntu 22.04 runners have one. It does not need CMake while aws-lc-sys has pre-generated bindings for the target. In `release.sh`, export `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_CMAKE_BUILDER=0` before `cargo build`, so a release links only the bundled AWS-LC and fails rather than switching to CMake. If gate 1.1 found a runner that needs CMake, install it in `release.yml` instead, and record why in design decision 5. Verify: a local `release.sh aarch64-apple-darwin` with `OPENSSL_DIR` set to an OpenSSL installation still builds from the bundled AWS-LC (no "Auto-detected system-installed AWS-LC" warning), and the release workflow passes.
- [ ] 3.2 glibc floor: `release.sh` keeps printing the newest `GLIBC_` version on Linux, and also prints the library's exported dynamic symbols other than the NIF entry points (expected: none). Write the measured floor from the release workflow into design decision 5, the README and the CHANGELOG. Verify: the workflow log for both Linux targets.
- [ ] 3.3 ASan for AWS-LC: in `asan.sh`, change the comments from `ring`'s C code to AWS-LC's, keep the `CC_<target>`/`CFLAGS_<target>` route, or the one gate 1.2 found, and fail before any test unless the linked AWS-LC library references `__asan_report*`. Update the CI comment that says clang compiles `ring`'s C code. Verify: `mise run asan` passes on both CI runners, and a local run with the CFLAGS export removed fails at the new check.
- [ ] 3.4 Fuzz targets: in `core/fuzz/src/lib.rs`, the fuzz client moves to `aws_lc_rs` and takes its preferred group (`X25519MLKEM768` or X25519) from the input, so `session` runs negotiate both. `run.sh` writes a hybrid ClientHello from that client as a seed for the `handshake` target before running, and does not commit it. Verify: `mise run fuzz`, and a test in the fuzz crate's library that checks each preference negotiates its group.
- [ ] 3.5 cargo-deny licences: aws-lc-rs 1.19.0 (`ISC AND (Apache-2.0 OR ISC)`), aws-lc-sys 0.47.0 (ISC, Apache-2.0, MIT and BSD-3-Clause, with `MIT-0` only as an alternative) and the new build crates fit today's `allow` list, as measured in planning. Name aws-lc-rs and aws-lc-sys and their expressions in `deny.toml`'s licence comment in place of `ring`'s. Add a licence to `allow`, or a crate-scoped `exceptions` entry, only if the locked versions need one, and name the crate in a comment. Verify: `mise run deny` for both lockfiles, and `mise run check`.

## 4. Interoperability and load

- [ ] 4.1 Hybrid-capable client: `test/go_client` (module `go 1.25`) reports `ConnectionState().CurveID`, and an Elixir interoperability test asserts `X25519MLKEM768`. The same client run with `GODEBUG=tlsmlkem=0` connects with X25519. Verify: `mix test` with the Go client tests included, in CI on Linux and macOS.
- [ ] 4.2 Classical client: the existing OTP 27 `ssl` client tests pass unchanged; OTP 27 offers no ML-KEM. If an OTP 28.3+ or 29 is available, record in design.md what it negotiates with default options and with `supported_groups: [x25519mlkem768, x25519]`, and whether it needed a HelloRetryRequest. This answers the open question and is not required for the change to land.
- [ ] 4.3 Load: rerun the memory-per-connection and handshake load tests (`mise run load`) once with OTP 27 clients (X25519) and once with the Go client negotiating the hybrid. Record both next to the `ring` numbers from `add-half-close-tls-server`, on the same machine.
- [ ] 4.4 Gateway clients: the `incus` CLI completes `incus remote add` and a query against a teals listener, as in task 1.5 of `add-half-close-tls-server`, and a Docker CLI hijack (task 1.1 of that change) still passes. Record the group each negotiated, from a packet capture or the server's debug log.

## 5. Documentation and follow-up

- [ ] 5.1 CHANGELOG and README: the hybrid group, the switch from `ring` to AWS-LC, the measured artifact size and glibc floor, and that source builds outside the pre-generated targets need CMake and libclang. Verify: `mise run check`.
- [ ] 5.2 Once `add-half-close-tls-server` and this change are both archived, reword the `native-packaging` requirement "Native input is fuzzed and sanitized" from `ring`'s C code to the crypto library's, with a MODIFIED delta in a small change of its own. Verify: `openspec validate --all --strict`.
