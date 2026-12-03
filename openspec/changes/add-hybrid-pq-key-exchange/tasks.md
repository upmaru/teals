## 1. Gates before building

The maintainer chose the `aws_lc_rs` provider. The planning evidence in
design.md comes from a scratch project on macOS arm64, not from this
library. These gates run the real build with `aws_lc_rs` on a throwaway
branch, `feature/hybrid-pq-gates`, which is not for merging. If any of them
fails, record why here and bring it to the maintainer before building
further.

The throwaway branch is more than the `core/Cargo.toml` feature. With the
feature alone, `config.rs`, `session.rs` and the fuzz client did not
compile, so they moved to `aws_lc_rs::default_provider()`. Then
`certificate_request_by_mode` failed, because the server's
CertificateRequest now listed ECDSA P-521 (0x0603) and ML-DSA-44/65/87
(0x0904 to 0x0906), the widening design decision 3 predicted. So the
branch also carries:

- a prototype of decision 3: ring's 14 verification algorithms taken from
  `webpki::aws_lc_rs`, which needs `rustls-webpki` as a direct dependency;
- one Rust test, `hybrid_key_exchange`, in which a client offering only
  `X25519MLKEM768` gets it in a full handshake and exchanges data, so ASan
  reaches ML-KEM;
- `AWS_LC_SYS_USE_SYSTEM=0`/`AWS_LC_SYS_CMAKE_BUILDER=0` and an export
  listing in `release.sh` (decision 5);
- the instrumentation check in `asan.sh` (decision 6).

With those, `mise run check` passed locally (28 Rust and 197 Elixir tests).
Group 2's tasks still own the real versions of this code. Runs were
started by hand (`workflow_dispatch`) on that branch on 2026-12-03, with
no pull request.

- [x] 1.1 Release targets: run `.github/workflows/release.yml` on the throwaway branch. All three targets build with aws-lc-sys's `cc` builder, not CMake. Record each artifact's size against the `ring` build, and the newest `GLIBC_` version `release.sh` prints for each Linux artifact (today `GLIBC_2.34`; at most 2.35 on the Ubuntu 22.04 runners). The `test` job passes on each target's runner.

  Result: passed, in Release runs 47061515760 and 47062406908.
  - **CMake:** the runners have CMake installed, so the first run alone proved nothing about it. The second run set `AWS_LC_SYS_CMAKE_BUILDER=0` and `AWS_LC_SYS_USE_SYSTEM=0`, which makes aws-lc-sys fail rather than use CMake or a system copy, and all three targets still built. Locally on macOS with no `cmake` installed, `release.sh aarch64-apple-darwin` also built.
  - **glibc:** both Linux libraries need `GLIBC_2.34` at most, unchanged from `ring` (Release run 47058380331 on `release/0.1.0`).
  - **Size:** the uploaded `.tar.gz` artifacts went from 729,561 to 1,370,084 bytes (`aarch64-apple-darwin`), 839,943 to 1,502,194 (`x86_64-unknown-linux-gnu`) and 781,222 to 1,366,670 (`aarch64-unknown-linux-gnu`). The unpacked macOS library is 2,874,464 bytes.
  - **Exports:** the Linux libraries export only `nif_init` and `teals_nif_nif_init`. Their dynamic tables also hold four weak *undefined* AWS-LC allocator hooks, `OPENSSL_memory_alloc`, `_realloc`, `_free` and `_get_size` (see design risks). The macOS library has none.
  - **Artifact tests:** passed on each target's runner: 174 tests on macOS 15, and 191 on each Ubuntu 22.04 runner, with none failing.
  - **Release follow-up:** task 3.6 remains open until both Linux release artifacts pass the allocator isolation check.
- [x] 1.2 ASan: on the same commit, `mise run asan` passes in CI on `ubuntu-24.04` (clang 18) and `macos-15`, and `nm` shows `__asan_report` references in the AWS-LC static library under `native/teals_nif/target/asan`. If Linux fails or the library is not instrumented, try `AWS_LC_SYS_SANITIZER=asan` with CMake installed in the job, and record which route works.

  Result: CI run 47061510411 passed on the initial gate commit. Follow-up
  run 47063191309 passed with the prototype archive scan. Both used
  `asan.sh`'s existing `CC_<target>`/`CFLAGS_<target>` route.
  - **Instrumentation:** the prototype scanned the ASan target tree after the Rust suite ran. It found 776 (test build) and 808 (NIF build) `__asan_report` references in the AWS-LC archives on ubuntu-24.04, and 754 and 790 on macos-15. The scan gave 754 and 789 locally on macOS. Task 3.3 still needs to verify the archives actually linked in both builds before running either suite.
  - **Tests:** 28 Rust tests under ASan on each runner, including `hybrid_key_exchange`, which negotiated `X25519MLKEM768`. The Elixir suite with the ASan NIF ran 191 tests on Linux and 174 on macOS, with no failure and no report.
- [x] 1.3 Fuzzing: `cargo fuzz build` of `der`, `handshake` and `session` succeeds on the pinned nightly on Linux, and `mise run fuzz` passes with the default 60 s per target.

  Result: passed in CI run 47061510411 (`fuzz` job, ubuntu-24.04): `der` 11,936,373 runs, `handshake` 260,849 and `session` 64,135 in 61 s each, with no crash. It also passed locally on macOS. The fuzz client still prefers X25519, so fuzzing did not yet negotiate the hybrid; that is task 3.4.
- [x] 1.4 cargo-deny: `mise run deny` passes for both lockfiles with today's `deny.toml`. Record any warning it adds.

  Result: passed, in CI run 47061510411 (`deny` job) and locally: advisories, bans, licences and sources ok for both lockfiles, with no new warning. The only warning is the existing one that the NIF workspace does not use the `libfuzzer-sys` exception. The lockfiles only gained crates: `aws-lc-rs` 1.19.0, `aws-lc-sys` 0.47.0, `cmake`, `dunce`, `fs_extra`, `getrandom`, `jobserver`, `pkg-config` and `r-efi`. `ring` stays listed in the lockfile but is out of the build graph (`cargo tree -i ring` prints nothing).

## 2. Provider switch

- [ ] 2.1 `native/teals_nif/core/Cargo.toml`: replace the `ring` feature with `aws_lc_rs`, giving `features = ["aws_lc_rs", "std"]` with `default-features = false`, and leave `prefer-post-quantum` off (design decision 2). Update both lockfiles (`Cargo.lock` and `core/fuzz/Cargo.lock`). Verify: `cargo tree -e features -i rustls` shows no `prefer-post-quantum`, `cargo tree -i ring` prints nothing for either workspace, and `cargo tree -i aws-lc-sys` shows it under rustls only.
- [ ] 2.2 `config.rs`: replace `rustls::crypto::ring::default_provider()` with one `CryptoProvider` built from `rustls::crypto::aws_lc_rs::default_provider()`. Set `kx_groups` to exactly `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`, and `signature_verification_algorithms` to teals's fixed table of the 14 algorithms `ring` verifies (design decision 3). Take the table from `webpki::aws_lc_rs`, which needs `rustls-webpki` (`default-features = false`, `aws-lc-rs`) as a direct dependency at the version rustls locks; the gate branch's prototype is a starting point. Use the provider for the server, `AnyCertificate` and `WebPkiClientVerifier`. Verify: a Rust test asserts the group list, and that the advertised verify schemes equal the previous `ring` list.
- [ ] 2.3 Key limits: decision 7 of `add-half-close-tls-server` documents RSA identities of 2048 to 4096 bits and no P-521 as `ring`'s limits. With `aws-lc-rs` they become teals's own choice, kept as they are (design decision 3). The existing Rust and Elixir tests pass unmodified: identities with P-521, RSA-1024 or RSA-8192 refused; `:request` clients with P-521 or RSA-PSS keys sent as no certificate; RSA-8192 clients accepted. Reword the `der.rs` comment on `server_supported` from `ring`'s limits to the key table. Verify: `mix test` and `cargo test -p teals_core`.
- [ ] 2.4 `session.rs` test clients: replace their `ring::default_provider()` with `aws_lc_rs`. Add Rust tests with a rustls client:
  - the hybrid when the client prefers it (`negotiated_key_exchange_group` is `X25519MLKEM768`, handshake kind `Full`);
  - X25519 when it lists X25519 first (`Full`);
  - a HelloRetryRequest, then the hybrid, when it lists the hybrid first and sends only an X25519 share;
  - a hybrid-only client;
  - secp256r1 and secp384r1 clients;
  - no group in common failing with an alert.

  Verify: `cargo test -p teals_core`.
- [ ] 2.5 Hybrid key share validation: exercise truncated, oversized and invalid encapsulation key cases with `X25519MLKEM768` selected. Assert an `illegal_parameter` alert and an error with no panic, and check that later calls behave as after any failed handshake. Also exercise a well-formed ClientHello that lists X25519 first with a valid X25519 share and an invalid hybrid share. Assert it completes with X25519 without a HelloRetryRequest. Verify: `cargo test -p teals_core`.
- [ ] 2.6 Elixir: `Teals.config/1` with a `:key_exchange` or `:groups` option returns `{:error, {:unknown_option, name}}`. Document the supported groups in `Teals.config/1` and the README. Verify: `mix test`, and `mix docs` with no warnings.

## 3. Build, sanitizer, fuzzing and dependency checks

- [ ] 3.1 C toolchain for release builds. AWS-LC needs a C compiler on every release target, as `ring` did; the macOS 15 and Ubuntu 22.04 runners have one. It does not need CMake while aws-lc-sys has pre-generated bindings for the target. In `release.sh`, export `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_CMAKE_BUILDER=0` before `cargo build`, so a release links only the bundled AWS-LC and fails rather than switching to CMake. If gate 1.1 found a runner that needs CMake, install it in `release.yml` instead, and record why in design decision 5. Verify: a local `release.sh aarch64-apple-darwin` with `OPENSSL_DIR` set to an OpenSSL installation still builds from the bundled AWS-LC (no "Auto-detected system-installed AWS-LC" warning), and the release workflow passes.
- [ ] 3.2 glibc floor and exports: `release.sh` keeps printing the newest `GLIBC_` version on Linux. Print the defined dynamic symbols and fail if an export other than `nif_init` or `teals_nif_nif_init` appears. Apply the separate allocator import check in task 3.6. Write the measured floor from the release workflow into design decision 5, the README and the CHANGELOG. Verify: the workflow log for both Linux targets.
- [ ] 3.3 ASan for AWS-LC: in `asan.sh`, retain the target-specific clang flags demonstrated by gate 1.2. Build the Rust test executable and the NIF used by the Elixir suite before either suite runs. Identify each linked AWS-LC archive from its build's link inputs. Fail before running either suite if either archive cannot be identified, is missing, or has no `__asan_report*` references. Update the script and CI comments to describe AWS-LC. Verify: `mise run asan` passes on both CI runners. Negative checks cover an uninstrumented linked archive and a missing linked archive while a stale instrumented archive is present. Both checks must fail before any tests run.
- [ ] 3.4 Fuzz targets: in `core/fuzz/src/lib.rs`, the fuzz client moves to `aws_lc_rs` and takes its preferred group (`X25519MLKEM768` or X25519) from the input, so `session` runs negotiate both. `run.sh` writes a hybrid ClientHello from that client as a seed for the `handshake` target before running, and does not commit it. Verify: `mise run fuzz`, and a test in the fuzz crate's library that checks each preference negotiates its group.
- [ ] 3.5 cargo-deny licences: aws-lc-rs 1.19.0 (`ISC AND (Apache-2.0 OR ISC)`), aws-lc-sys 0.47.0 (ISC, Apache-2.0, MIT and BSD-3-Clause, with `MIT-0` only as an alternative) and the new build crates fit today's `allow` list, as measured in planning. Name aws-lc-rs and aws-lc-sys and their expressions in `deny.toml`'s licence comment in place of `ring`'s. Add a licence to `allow`, or a crate-scoped `exceptions` entry, only if the locked versions need one, and name the crate in a comment. Verify: `mise run deny` for both lockfiles, and `mise run check`.

- [ ] 3.6 Linux allocator isolation: build or link the bundled AWS-LC so neither Linux artifact has unresolved `OPENSSL_memory_*` allocator hooks, within the project's native-code constraints. Have `release.sh` inspect each artifact's dynamic symbol table and fail before upload on any such import, including weak imports. Verify: both Linux release workflow jobs pass and report the result of `objdump -T`; the check rejects a gate artifact that contains the weak imports recorded in task 1.1. If allocator isolation cannot be achieved, record the evidence and return the decision to the maintainer before releasing.

## 4. Interoperability and load

- [ ] 4.1 Hybrid-capable client: `test/go_client` (module `go 1.25`) reports `ConnectionState().CurveID`, and an Elixir interoperability test asserts `X25519MLKEM768`. The same client run with `GODEBUG=tlsmlkem=0` connects with X25519. Verify: `mix test` with the Go client tests included, in CI on Linux and macOS.
- [ ] 4.2 Classical client: the existing OTP 27 `ssl` client tests pass unchanged; OTP 27 offers no ML-KEM. If an OTP 28.3+ or 29 is available, record in design.md what it negotiates with default options and with `supported_groups: [x25519mlkem768, x25519]`, and whether it needed a HelloRetryRequest. This answers the open question and is not required for the change to land.
- [ ] 4.3 Load: run the Go fleet memory-per-connection and handshake load
  cases (`mise run load`) on one machine with the same Go client build and
  workload settings. Measure `ring` with X25519, AWS-LC with X25519, and
  AWS-LC with `X25519MLKEM768`. Set `GODEBUG=tlsmlkem=0` for the X25519
  runs and enable the hybrid for the third. Use the client's
  `ConnectionState().CurveID` to assert the expected group on every measured
  connection and record the three measurements together.
- [ ] 4.4 Gateway clients: the `incus` CLI completes `incus remote add` and a query against a teals listener, as in task 1.5 of `add-half-close-tls-server`, and a Docker CLI hijack (task 1.1 of that change) still passes. Record the group each negotiated, from a packet capture or the server's debug log.

## 5. Documentation

- [ ] 5.1 CHANGELOG and README: the hybrid group, the switch from `ring` to AWS-LC, the measured artifact size and glibc floor, and that source builds outside the pre-generated targets need CMake and libclang. Verify: `mise run check`.
