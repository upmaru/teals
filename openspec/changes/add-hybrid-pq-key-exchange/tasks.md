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

- [x] 2.1 `native/teals_nif/core/Cargo.toml`: replace the `ring` feature with `aws_lc_rs`, giving `features = ["aws_lc_rs", "std"]` with `default-features = false`, and leave `prefer-post-quantum` off (design decision 2). Update both lockfiles (`Cargo.lock` and `core/fuzz/Cargo.lock`). Both Cargo trees show rustls 0.23.46 without `prefer-post-quantum` or `ring`. AWS-LC resolves only through rustls and its shared rustls-webpki dependency from task 2.2.
- [x] 2.2 `config.rs`: replace `rustls::crypto::ring::default_provider()` with one `CryptoProvider` built from `rustls::crypto::aws_lc_rs::default_provider()`. Set `kx_groups` to exactly `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`, and `signature_verification_algorithms` to teals's fixed table of the 14 algorithms `ring` verifies (design decision 3). Take the table from `webpki::aws_lc_rs`, which needs `rustls-webpki` (`default-features = false`, `aws-lc-rs`) as a direct dependency at the version rustls locks. Use the provider for the server, `AnyCertificate` and `WebPkiClientVerifier`. The fixed group list and the ordered signature schemes pass in the Rust suite on macOS arm64.
- [x] 2.3 Key limits: the existing Rust and Elixir key-table tests passed on macOS arm64. The server refuses P-521, RSA-1024 and RSA-8192 identities. In `:request`, P-521 and RSA-PSS clients send no certificate and RSA-8192 clients are accepted. The `server_supported` comment describes the teals key table.
- [x] 2.4 `session.rs` test clients: replace their `ring::default_provider()` with `aws_lc_rs`. The Rust suite on macOS arm64 covers:
  - the hybrid when the client prefers it (`negotiated_key_exchange_group` is `X25519MLKEM768`, handshake kind `Full`);
  - X25519 when it lists X25519 first (`Full`);
  - a HelloRetryRequest, then the hybrid, when it lists the hybrid first and sends only an X25519 share;
  - a hybrid-only client;
  - secp256r1 and secp384r1 clients;
  - no group in common failing with an alert.

  Verify: `cargo test -p teals_core`.
- [x] 2.5 Hybrid key share validation: exercise truncated, oversized and invalid encapsulation key cases with `X25519MLKEM768` selected. Each returns `illegal_parameter`, and later calls see a closed session. A valid preferred X25519 share still completes without a HelloRetryRequest when the unused hybrid share is invalid. All cases pass in the Rust suite on macOS arm64.
- [x] 2.6 Elixir: `Teals.config/1` returns `{:error, {:unknown_option, name}}` for `:key_exchange` and `:groups`. The API docs and README list the fixed groups. The Elixir suite passed and `mix docs` completed without warnings on macOS arm64.

## 3. Build, sanitizer, fuzzing and dependency checks

- [ ] 3.1 C toolchain for release builds. AWS-LC needs a C compiler on every release target, as `ring` did; the macOS 15 and Ubuntu 22.04 runners have one. It does not need CMake while aws-lc-sys has pre-generated bindings for the target. In `release.sh`, export `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_CMAKE_BUILDER=0` before `cargo build`, so a release links only the bundled AWS-LC and fails rather than switching to CMake. If gate 1.1 found a runner that needs CMake, install it in `release.yml` instead, and record why in design decision 5. Verify: a local `release.sh aarch64-apple-darwin` with `OPENSSL_DIR` set to an OpenSSL installation still builds from the bundled AWS-LC (no "Auto-detected system-installed AWS-LC" warning), and the release workflow passes.

  Local macOS arm64 build passed with `OPENSSL_DIR` set. The suite
  loaded the stripped artifact through its checksum file, with zero failures.

- [ ] 3.2 glibc floor and exports: verify `GLIBC_2.34` and only `nif_init` and `teals_nif_nif_init` in the final Linux release artifacts, and record the measurements in the design, README and CHANGELOG. Both Linux builds in the [initial Release run](https://github.com/upmaru/teals/actions/runs/47405395155) passed these checks. Repeat them after the linker correction in task 3.6.

  The hosted `.tar.gz` files measured 1,506,603 bytes (Linux x86_64),
  1,369,047 bytes (Linux arm64), and 1,373,737 bytes (macOS arm64).
  All three matched the hosted checksum artifact. In local Debian 12
  containers, both Linux architectures reported the same floor and had
  no dynamic crypto dependency. Both local Rust suites passed 34 tests.
- [x] 3.3 ASan for AWS-LC: `asan.sh` identifies and verifies the linked AWS-LC archive for each build before either suite starts. Hosted [Ubuntu 24.04](https://github.com/upmaru/teals/actions/runs/47405395275/job/145294485529) and [macOS 15](https://github.com/upmaru/teals/actions/runs/47405395275/job/145294485634) logs show both archive checks before 34 passing Rust tests on each runner and passing Elixir suites with 196 and 179 tests, respectively.

  Local macOS arm64 run verified both linked archives and passed 34 Rust
  tests and the Elixir suite. The uninstrumented and missing archive probes
  both exited before either suite, despite an instrumented archive elsewhere
  in the target directory.

- [x] 3.4 Fuzz targets: the fuzz client takes its preference (`X25519MLKEM768` or X25519) from the input. The fuzz crate's library test confirms both negotiate. `run.sh` generates an ignored hybrid ClientHello for the `handshake` corpus. The library test and the 60-second run of each target passed on macOS arm64. The [hosted Ubuntu fuzz job](https://github.com/upmaru/teals/actions/runs/47405395275/job/145294485691) also passed all three targets.
- [x] 3.5 cargo-deny licences: `deny.toml` describes aws-lc-rs and aws-lc-sys. The locked crates fit the existing allow list. `mise run deny` passed for both lockfiles with the existing unused `libfuzzer-sys` exception warning in the NIF workspace. `mise run check` passed on macOS arm64.

- [ ] 3.6 Linux allocator isolation: `release.sh` resolves the optional AWS-LC allocator hooks locally and rejects any remaining unresolved `OPENSSL_memory_*` import, including weak imports, before upload. Verify both hosted Linux builds and artifact suites after the linker correction.

  The guard rejected the saved x86_64 gate artifact and printed all four
  weak imports. The [initial arm64 artifact suite](https://github.com/upmaru/teals/actions/runs/47405395155/job/145296487718)
  and [its retry](https://github.com/upmaru/teals/actions/runs/47405395155/job/145298240269)
  exited with `SIGILL`. GNU ld on arm64 left four relative relocations
  where the allocator hook pointers should have stayed null. Pinning
  rustc's bundled LLD preserves the null values during loading.

## 4. Interoperability and load

- [x] 4.1 Hybrid-capable client: `test/go_client` reports `ConnectionState().CurveID`. The Go tests assert `X25519MLKEM768` by default and X25519 with `GODEBUG=tlsmlkem=0`. The hosted [Ubuntu 24.04](https://github.com/upmaru/teals/actions/runs/47405395275/job/145294485495) and [macOS 15](https://github.com/upmaru/teals/actions/runs/47405395275/job/145294485739) library jobs ran the Go tests with zero failures.

  Both Go 1.25.14 cases passed on macOS arm64, from source and against the
  stripped release artifact. Both clients read the reply after sending
  `close_notify`.

- [x] 4.2 Classical client: the existing OTP 27 `ssl` client tests passed unchanged on macOS arm64 with the pinned OTP 27.3.4.16. The optional newer OTP negotiation probe remains an open question in the design.
- [x] 4.3 Load: run the Go fleet memory-per-connection and handshake load
  cases (`mise run load`) on one machine with the same Go client build and
  workload settings. Measure `ring` with X25519, AWS-LC with X25519, and
  AWS-LC with `X25519MLKEM768`. Set `GODEBUG=tlsmlkem=0` for the X25519
  runs and enable the hybrid for the third. Use the client's
  `ConnectionState().CurveID` to assert the expected group on every measured
  connection and record the three measurements together. All three runs
  passed on macOS arm64 with the same client binary, 1,000 connections
  per case and a 30-second mixed run. See the design's local load comparison.
- [x] 4.4 Gateway clients: on macOS arm64, Incus CLI 7.5.1 completed remote add and query, and Docker CLI 29.8.2 passed all six hijack tests against the scripted engine. Capturing the server's outgoing ServerHello records showed `X25519MLKEM768` (0x11EC) in seven Incus and 19 Docker handshakes.

## 5. Documentation

- [x] 5.1 CHANGELOG and README: document the hybrid group, the switch from `ring` to AWS-LC, measured artifact sizes, the glibc floor and the extra source-build tools for targets without pre-generated bindings. `mise run check` passed on macOS arm64.
