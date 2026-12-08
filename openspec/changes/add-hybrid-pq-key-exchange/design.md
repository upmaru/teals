## Context

See the proposal for why. Today `native/teals_nif/core/Cargo.toml` builds
rustls 0.23 (locked at 0.23.46) with `default-features = false` and the
`ring` and `std` features. `core/src/config.rs` builds every `ServerConfig`
from `rustls::crypto::ring::default_provider()`, and the Rust tests in
`session.rs` and the fuzz client in `core/fuzz/src/lib.rs` use the same
provider. In rustls 0.23.46 that provider's `ALL_KX_GROUPS` is X25519,
secp256r1 and secp384r1. ML-KEM, and the hybrid groups built on it, exist
only in the `aws_lc_rs` provider (`crypto::aws_lc_rs::kx_group::X25519MLKEM768`).
Its hybrid combiner, `aws_lc_rs::pq::hybrid::Hybrid`, is `pub(crate)`, so it
cannot be reused around another provider.

Constraints from the project:

- `openspec/config.yaml`: never implement TLS protocol logic or cryptography
  here.
- AGENTS.md: the crates forbid their own `unsafe` code, do no I/O, build with
  `panic = "unwind"`, and run handshake input on dirty CPU schedulers.
- `add-half-close-tls-server` decision 7 documents the key table, whose
  limits come from `ring`. Decision 12 documents the licences, the three
  release targets and the glibc floor. `release.yml` builds natively on
  macOS 15 and Ubuntu 22.04 (x86_64 and Arm), and both Linux libraries
  currently need `GLIBC_2.34` at most (tasks 8.1 and 8.3 of that change).

How rustls 0.23.46 picks a group as a server, which shapes everything below
(`server/hs.rs`, `choose_suite_and_kx_group`, and `server/tls13.rs`): it walks
the client's `supported_groups` in the client's order and takes the first
group the server also supports. Its own list order does not matter for this.
If the client sent no key share for that group, the server sends a
HelloRetryRequest for it, which costs one round trip.

## Goals / Non-Goals

**Goals:**

- Negotiate `X25519MLKEM768` with every client that prefers it, with no new
  native code of our own and no new `unsafe`.
- Leave every other observable behaviour unchanged: the classical groups,
  the key table, the client certificate modes, the API and the options.
- Keep the release targets, ASan, fuzzing and cargo-deny gates as strict as
  they are, now covering the new C library.

**Non-Goals:**

- Post-quantum authentication (ML-DSA certificates and signatures).
- Other post-quantum groups: `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or
  pure `MLKEM768` and `MLKEM1024`. Pure ML-KEM drops the classical safety
  net, and the other hybrids are not what the gateway's clients offer first.
- A FIPS build (`aws-lc-rs/fips`), which needs CMake and Go to build.
- Reporting the negotiated group through the Elixir API.
- Widening the key table (P-521, RSA over 4096 bits), which the new provider
  would allow.

## Evidence so far

Gathered while planning in a scratch Cargo project outside this repository,
on macOS arm64 (Apple silicon) with Rust 1.100.0 on 2026-12-03. None of it
is a test of this library.

| Question | Result |
| --- | --- |
| What does rustls 0.23.46 with `aws_lc_rs` resolve to? | `aws-lc-rs` 1.19.0 and `aws-lc-sys` 0.47.0. New crates compared with `ring`: `aws-lc-rs`, `aws-lc-sys`, and the build-only `cmake`, `dunce`, `fs_extra`, `jobserver`, `pkg-config`, plus `getrandom` and `r-efi` in the lockfile. `ring` leaves the build graph. |
| Does it need CMake on the release targets? | No. aws-lc-sys 0.47.0 ships pre-generated bindings for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (and Intel macOS and musl Linux). With bindings present and no sanitizer requested, its build script uses the `cc` builder, which needs only a C compiler. It built on macOS arm64 with no `cmake` on `PATH`. Linux was not built. |
| Size and cold build time | A stripped release cdylib that only builds the provider: 2,177,584 bytes with `aws_lc_rs` and 765,872 with `ring`. Cold release build of the dependencies: 12.5 s and 5.4 s. |
| Symbols | The cdylib exports only its own entry point. 3,706 of AWS-LC's 3,726 global functions also carry an `aws_lc_0_47_0_` prefix, so they cannot clash with the OpenSSL that OTP's `crypto` loads into the same VM. Checked on macOS only. |
| cargo-deny with this repo's `deny.toml` | advisories, bans, licences and sources ok. `aws-lc-sys` declares `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)`, `aws-lc-rs` `ISC AND (Apache-2.0 OR ISC)`, and `dunce` `CC0-1.0 OR MIT-0 OR Apache-2.0`. All fit the existing allow list. |
| Does `asan.sh`'s way of instrumenting C reach AWS-LC? | Yes, on macOS. With `asan.sh`'s `CC_<target>` and `CFLAGS_<target>` and `-Zsanitizer=address`, the `cc` builder compiled AWS-LC instrumented: its static library references `__asan_report*` 754 times, against 0 in a plain build. A test that builds the provider passed under ASan. No handshake ran under ASan. aws-lc-sys's own sanitizer switch (`AWS_LC_SYS_SANITIZER`, or its `asan` feature) forces the CMake builder instead. |
| Group negotiated, scratch rustls server, ECDSA P-256 identity | Against `aws_lc_rs`: Go 1.24.11 and 1.25.14 clients built from a module declaring `go 1.24` got `X25519MLKEM768`, as a full handshake with no HelloRetryRequest. The same clients built from a module declaring `go 1.23`, Go 1.25.14 run with `GODEBUG=tlsmlkem=0`, Go 1.23.7, and OTP 27 `ssl` (the pinned 27.3.4.16) got X25519. Against `ring`: every client got X25519, also with no HelloRetryRequest. |
| The gateway's real clients | The `incus` 7.5.1 CLI (built with Go 1.27.1) and a Docker CLI build (Go 1.26.8) installed on the planning machine have no `tlsmlkem=0` in their `DefaultGODEBUG`, so they offer the hybrid. They were inspected, not connected. This repository's Go interoperability client (`test/go_client`) declares `go 1.25`. |

Read from source, not run:

- OTP `ssl` (`tls_v1.erl` at each release tag). 28.0 has no ML-KEM. 28.1
  adds pure ML-KEM groups. 28.3 to 28.5 list `x25519mlkem768` in the
  default groups but after `x25519` and the other ECC groups, so a rustls
  server picks X25519 for them. An OTP 28.3+ client gets the hybrid only
  with `supported_groups` naming it first, and only if its `crypto` is
  built on an OpenSSL with ML-KEM (`ssl` filters the groups by what
  `crypto` supports). OTP 29.0 lists `x25519mlkem768` first by default.
  Which key shares OTP sends, and so whether OTP 29 costs a
  HelloRetryRequest, was not checked.
- Browsers, from Cloudflare's post-quantum support table, a secondary
  source: `X25519MLKEM768` by default in Chrome 131+, Firefox 132+ desktop
  and Safari 26. Not tested; the gateway is not browser-facing.
- Pure-Rust ML-KEM crates, for option (b). RustCrypto `ml-kem` 0.3.4 is
  `Apache-2.0 OR MIT` and needs Rust 1.87; its README warns that it has
  never been independently audited. `libcrux-ml-kem` 0.0.12 is Apache-2.0
  and pre-1.0; parts of it are formally verified with hax and F*.
- Invalid client shares. rustls 0.23.46 maps any failure of
  `EncapsulationKey::new` (wrong length) or `encapsulate` to
  `PeerMisbehaved::InvalidKeyShare`. AWS-LC 0.47.0's encapsulation
  (mlkem-native, `mlk_kem_enc_derand`) runs the FIPS 203 public-key check
  first, so an encapsulation key with out-of-range coefficients is refused
  rather than used.
- rustls's own README calls the `aws-lc-rs` provider the one with a complete
  feature set, including post-quantum algorithms, and `ring` the more
  limited one. rustls 0.24 (in development) moves each provider into its
  own crate.

Not measured while planning: the handshake and memory load tests, and any
client other than rustls's own negotiating through teals. The gates of task
group 1 later ran the real build on a throwaway branch; tasks.md records
their results:
- three release targets built without CMake;
- glibc floor still `GLIBC_2.34`;
- `.tar.gz` artifacts about 0.6 MB larger each;
- the ASan, fuzzing and cargo-deny probes pass, with runner details in tasks.md;
- a rustls client offering only `X25519MLKEM768` negotiated it through
  teals's own session under ASan.

These runs establish the provider's feasibility. Tasks 3.3 and 3.6 still
require pre-test verification of both linked archives and release artifacts
without unresolved allocator hooks.

## Decisions

### 1. The `aws-lc-rs` provider

The maintainer chose rustls's built-in `aws_lc_rs` provider. It supplies
`X25519MLKEM768` for the gateway's Go clients within the same rustls
engine teals uses for TLS 1.3 and half-close. Rustls owns the hybrid
implementation, and the fixed group list keeps the current classical
groups available. The release prototype built bundled AWS-LC on all
three targets without CMake, retained the Linux `GLIBC_2.34` floor and
added about 0.6 MB per compressed artifact. The larger native dependency
is acceptable subject to the final release checks, including Linux
allocator isolation in task 3.6.

| | (a) `aws-lc-rs` provider (chosen) | (b) `ring` plus our own hybrid on a pure-Rust ML-KEM (rejected) | (c) defer (rejected) |
| --- | --- | --- | --- |
| Who implements the hybrid | rustls (`X25519MLKEM768`, standardized in RFC 10024) | teals: splitting the shares, checking the encapsulation key, encapsulating, concatenating the secrets (ML-KEM first), around `ring`'s X25519 | nobody |
| Project rules | fits | breaks "never implement TLS protocol logic or cryptography here" | fits |
| C toolchain on the three release targets | Existing C compiler toolchain on all three targets (gate 1.1) | unchanged | unchanged |
| Source builds elsewhere | CMake and libclang where AWS-LC has no pre-generated bindings | unchanged | unchanged |
| glibc floor (today `GLIBC_2.34`) | unchanged, `GLIBC_2.34` (gate 1.1) | expected unchanged | unchanged |
| ASan | Gate 1.2 measured C instrumentation with the existing clang flags on Linux and macOS. AWS-LC's own sanitizer switch needs CMake | unchanged; the new crate is Rust | unchanged |
| Fuzzing | the existing targets reach the hybrid through rustls; AWS-LC's C runs uninstrumented for coverage, as `ring`'s does | the new combiner is our own code and needs its own target | unchanged |
| cargo-deny | passes today's `deny.toml` (measured) | `ml-kem` `Apache-2.0 OR MIT` or `libcrux-ml-kem` Apache-2.0, both fit | unchanged |
| Key table | the provider allows more (P-521 and ML-DSA verification, P-521 signing, possibly RSA over 4096); teals pins today's table (decision 3) | unchanged, `ring`'s | unchanged |
| Artifact size | about +1.4 MB per unpacked library, +0.6 MB per `.tar.gz` (gate 1.1) | small | unchanged |
| Upstream direction | rustls's full-featured provider | custom code to port to rustls 0.24's provider crates | wait for `ring` or rustls |
| Clients that get the hybrid | Go 1.24+ (module `go 1.24`+), OTP 29, OTP 28.3+ when configured, current browsers | same | none |

A teals-owned hybrid would put key-exchange cryptography and its validation
in this repository, outside the project's native-code rules. Deferring
keeps the gateway's capable clients on classical key exchange.

### 2. Groups set explicitly

teals builds its `CryptoProvider` from `aws_lc_rs::default_provider()` and
replaces `kx_groups` with exactly `[X25519MLKEM768, X25519, SECP256R1,
SECP384R1]`. It does not rely on the provider's defaults or on rustls's
`prefer-post-quantum` feature. A rustls or aws-lc-rs upgrade then cannot
silently add or drop a group, and a test asserts the set. The order does
not affect selection in rustls 0.23.46 (see Context). The hybrid comes
first in case a later rustls honours server preference. A test that a
client listing X25519 first still gets X25519 without a HelloRetryRequest
would catch such a change.

rustls's `prefer-post-quantum` feature stays off. In rustls 0.23.46 it
only reorders the provider's `DEFAULT_KX_GROUPS` and `ALL_KX_GROUPS`,
moving the hybrids to the front. teals replaces that list, and the server
follows the client's order anyway, so the feature would change nothing
teals uses. It would also make the order depend on a cargo feature that
another crate in a consumer's build could switch on.

Alternative rejected: the provider's `DEFAULT_KX_GROUPS`, whose contents
depend on cargo features and on the rustls version.

### 3. The key table does not change

Decision 7 of `add-half-close-tls-server` lists what is accepted, and
tests assert it: P-521 and RSA over 4096 bits refused as identities, P-521
and RSA-PSS keys "sent as no certificate" in `:request`. With `aws-lc-rs`:

- Identities stay gated by teals's own check (`der::KeyKind::server_supported`),
  which runs before rustls sees the key. It stays as it is, and only its
  comment changes from "what `ring` can sign" to "the table of decision 7".
- Client signature verification comes from the provider's
  `signature_verification_algorithms`, used by both `AnyCertificate` and
  `WebPkiClientVerifier`. In rustls 0.23.46 the `ring` provider verifies 14
  algorithms: ECDSA P-256 and P-384 with SHA-256 or SHA-384, Ed25519, and
  RSA PKCS#1 v1.5 and PSS with 2048-to-8192-bit `rsaEncryption` keys. The
  `aws_lc_rs` provider adds 8: ECDSA P-256 and P-384 with SHA-512, the
  three ECDSA P-521 algorithms, and ML-DSA-44, -65 and -87. teals sets this
  field to a fixed table of the same 14, both the list and the
  scheme mapping, built from the algorithms `rustls-webpki` exports for
  aws-lc-rs (`webpki::aws_lc_rs`). P-521 clients then still send no
  certificate, and the advertised `signature_algorithms` do not change.
  This needs `rustls-webpki` as a direct dependency, at the version rustls
  locks. Gate evidence: with the provider switched and nothing pinned,
  `certificate_request_by_mode` failed because the CertificateRequest
  listed 0x0603 (ECDSA P-521) and 0x0904 to 0x0906 (ML-DSA). With the
  pinned table it and every key-table test passed.

Widening the table to match OTP more closely (P-521 identities and
clients), or accepting ML-DSA client certificates, is a behaviour change of
its own, with its own tests and gateway migration notes. It gets its own
change.

### 4. Fixed key exchange policy

Every listener in this change uses the group list in decision 2. The list
lets capable clients negotiate the hybrid while preserving classical
connections, including from OTP 27. Document it in `Teals.config/1` and
the README.

Revisit a per-listener policy in a separate change when a deployment needs
one of these behaviours.

- Require hybrid key exchange for every connection to a listener whose
  clients can all negotiate it. A client offering only classical groups
  would then fail the handshake.
- Use classical groups only on a listener with a reproduced compatibility
  problem caused by hybrid negotiation, such as a peer that fails on the
  larger ServerHello or the additional retry.

Such a policy would filter the available groups for that listener and keep
the current list as the default. Rustls chooses from the filtered list in
the client's order, so a hybrid-only policy requires removing the classical
groups from that listener's list. The provider can remain AWS-LC.

### 5. Release builds use the bundled AWS-LC, built with `cc`

aws-lc-sys looks for a system AWS-LC (through `OPENSSL_DIR`,
`OPENSSL_LIB_DIR`/`OPENSSL_INCLUDE_DIR` or pkg-config) before building its
own, and uses CMake when the `cc` builder cannot be used. `release.sh`
exports `AWS_LC_SYS_USE_SYSTEM=0`, `AWS_LC_SYS_CMAKE_BUILDER=0` and
`AWS_LC_SYS_STATIC=1`. A release artifact contains the AWS-LC from
`Cargo.lock`. The build fails if the runner needs CMake. Consumers' source
builds keep aws-lc-sys's defaults. A
host that links its own AWS-LC on purpose may do so.

Both precompiled Linux artifacts must also pass a dynamic symbol check.
`release.sh` uses LLD bundled with the pinned Rust toolchain for the final
NIF link and resolves the four optional allocator hooks to null, so AWS-LC
uses its built-in allocation path.
`release.sh` fails before upload if an unresolved `OPENSSL_memory_*`
allocator hook appears, even as a weak import. If the bundled build cannot
isolate the allocator within the project's native-code constraints, task
3.6 returns the decision to the maintainer and blocks the release.

In the [initial hosted arm64 artifact](https://github.com/upmaru/teals/actions/runs/47405395155/job/145296487718),
GNU ld emitted relative relocations for the four null hook addresses. The
loader filled them with the NIF's load address and the artifact crashed.
The packaged NIF tests exercise the allocator after loading and catch
this failure as well as the dynamic symbol checks at build time.

The corrected Ubuntu 22.04 x86_64 and arm64 builds in
[Release run 47407821967](https://github.com/upmaru/teals/actions/runs/47407821967)
both reported `GLIBC_2.34`, only the two NIF entry points, and zero
unresolved AWS-LC allocator hooks.

Revisit the provider as a separate build choice if a deployment requires
an artifact without AWS-LC, or if AWS-LC cannot pass the required release
gates. Rustls accepts a provider at server configuration time, so an
alternative build can keep the TLS engine and use one provider selected
at compile time. Compiling several providers into one NIF and selecting
at runtime keeps their native dependencies in the artifact and adds
release and interoperability coverage for each provider.

`rustls-openssl` is a candidate for an alternative build. It supports the
same hybrid with a compatible OpenSSL build. Ubuntu 22.04 ships OpenSSL
3.0, so the alternative would need to supply OpenSSL 3.5 or later for
ML-KEM. See the [provider documentation](https://docs.rs/rustls-openssl/0.4.2/rustls_openssl/),
[OpenSSL 3.5 release notes](https://openssl-library.org/post/2025-04-08-openssl-35-final-release/)
and [Ubuntu 22.04 OpenSSL package](https://packages.ubuntu.com/jammy/openssl).

Qualify any candidate against the supported targets, packaging and native
checks, certificate behaviour, and the gateway's TLS and half-close tests.

### 6. ASan keeps `asan.sh`'s route

`asan.sh` already sets `CC_<target>` and `CFLAGS_<target>` with
`-fsanitize=address`. Gate 1.2 confirmed that aws-lc-sys's `cc` builder reads
the same variables on Linux and macOS. The script will build the Rust test
executable and the NIF before running either suite. It will identify the
AWS-LC archive from each build's link inputs and require
`__asan_report*` references in both. An unidentified, missing or
uninstrumented linked archive fails the run. Files from other builds are
irrelevant to the check. AWS-LC's own `AWS_LC_SYS_SANITIZER=asan` is the
fallback if Linux needs it and would add CMake to the ASan job. The
instrumentation covers C and Rust. Assembly is outside its coverage.

### 7. Fuzzing reaches the hybrid

The fuzz workspace follows `teals_core`'s provider. Its client
(`core/fuzz/src/lib.rs`) takes the group it prefers from the input, either
`X25519MLKEM768` or X25519. `mise run check` runs the library test that
verifies both preferences negotiate their group. Random bytes almost never
form a valid 1,216-byte hybrid share. Before each fuzz run, `run.sh`
generates a seed with the handshake target's chunk-size byte followed by a
ClientHello offering the hybrid. The generated seed is ignored by Git.

### 8. Interoperability evidence through teals

- Rust tests in `teals_core` use a rustls client: the hybrid when the client
  prefers it, X25519 when it lists X25519 first, a HelloRetryRequest when it
  lists the hybrid first without a share, and a hybrid-only client. A bad
  share for the selected hybrid group produces an `illegal_parameter`
  alert as specified by RFC 10024. A valid X25519 share still succeeds
  when X25519 is selected and the unused hybrid share is invalid.
- The Go interoperability client reports `ConnectionState().CurveID`
  (Go 1.25), and an Elixir test asserts `X25519MLKEM768`.
- The OTP `ssl` client of the existing tests (OTP 27, pinned) asserts that
  it still connects. It cannot report the group.
- Run the Go fleet memory-per-connection and handshake-load cases on the
  same machine for `ring` with X25519, AWS-LC with X25519, and AWS-LC with
  `X25519MLKEM768`. Use the same client build and workload settings.
  Assert each run's negotiated group using the Go client's `CurveID`.

### Local load comparison

On macOS 27.2.1 arm64 (Apple M4 Max, 16 schedulers), a single pass of
`mise run load` per configuration used the same Go 1.25.14 binary, 1,000
connections per case and a 30-second mixed run. The `ring` baseline came
from teals at commit `6a21243` with the same Go fleet assertions. Every
measured connection negotiated the expected group and all six load tests
passed in each configuration.

Memory per connection in KiB with the P-384 identity:

| Memory | ring / X25519 | AWS-LC / X25519 | AWS-LC / X25519MLKEM768 |
| --- | ---: | ---: | ---: |
| Idle RSS | 13.7 | 10.7 | 11.1 |
| Idle BEAM | 13.2 | 13.1 | 14.1 |
| Idle native | 6.3 | 6.4 | 10.4 |
| RSS after 64 KiB each way | 80.6 | 76.0 | 76.2 |
| BEAM after 64 KiB each way | 12.6 | 12.5 | 13.1 |
| Native after 64 KiB each way | 18.3 | 18.2 | 18.4 |

At 64 concurrent connections, each cell gives connections per second
and client handshake median and 99th percentile in milliseconds.

| Identity | ring / X25519 | AWS-LC / X25519 | AWS-LC / X25519MLKEM768 |
| --- | ---: | ---: | ---: |
| ECDSA P-256 | 8,882 / 2.4 / 7.5 | 9,234 / 2.0 / 8.0 | 7,452 / 3.2 / 8.8 |
| ECDSA P-384 | 6,038 / 4.0 / 16.7 | 6,028 / 3.4 / 11.0 | 5,671 / 4.2 / 14.0 |
| RSA-2048 | 8,650 / 2.5 / 8.8 | 8,448 / 2.5 / 8.4 | 6,184 / 3.5 / 33.0 |
| RSA-4096 | 4,452 / 8.1 / 20.9 | 4,573 / 8.0 / 20.9 | 4,317 / 9.6 / 19.1 |

The mixed run handled 4,921, 4,941 and 4,607 exchanges per second,
respectively. No measured run reported a normal scheduler call over 100 ms.

## Risks / Trade-offs

- **A larger C dependency in the BEAM**: a memory fault, or an abort inside
  AWS-LC, stops the VM. `panic = "unwind"` cannot catch C. → ASan and
  fuzzing as in decisions 6 and 7, and advisories through cargo-deny.
  AWS-LC is the library behind aws-lc-rs and AWS's TLS stacks, and the
  provider rustls recommends for full features.
- **glibc floor**: measured unchanged at `GLIBC_2.34` (gate 1.1). The
  `release.sh` line that prints it keeps a later AWS-LC bump visible.
- **Weak allocator hooks on Linux**: the gate artifacts import four weak,
  unprefixed symbols, `OPENSSL_memory_alloc`, `OPENSSL_memory_realloc`,
  `OPENSSL_memory_free` and `OPENSSL_memory_get_size`. Another native
  library exporting these symbols into the BEAM's global scope can change
  AWS-LC's allocator. AWS-LC resolves the hooks individually, so a partial
  set can send allocation and freeing through different paths and crash
  the VM. The macOS gate artifact had no such imports. Task 3.6 requires
  allocator isolation on both Linux release artifacts.
- **Source builds on unusual targets now need CMake and libclang** →
  documented in the README. The three release targets, Intel macOS and musl
  Linux have pre-generated bindings.
- **Bigger handshakes**: the client's hybrid share is 1,216 bytes and ours
  1,120, plus one ML-KEM encapsulation per hybrid handshake, on the dirty
  CPU scheduler that already runs handshake input. → rerun the handshake
  and memory load tests with a client that negotiates the hybrid (task 4.3).
- **An extra round trip** for a client that lists the hybrid first but sends
  only a classical share. → It asked for the hybrid. Covered by a test, and
  no known gateway client does this.
- **ML-KEM is young**: the hybrid keeps X25519's strength if ML-KEM falls.
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines the
  IANA-registered group (0x11EC).
- **Wrong evidence about clients**: OTP 28's and the browsers' behaviour is
  read, not measured. → The design claims only what the Go and OTP 27 runs
  showed, and the spec scenarios use those clients.

## Migration Plan

1. Run the gates (task group 1) on this change's branch. If any fails,
   record the result in tasks.md and bring it to the maintainer before
   building further.
2. Land the provider switch, tests and build changes in one release (a
   minor version, since the native dependency changes). No consumer change
   is needed. The CHANGELOG names the new C library, the size change and
   the glibc floor.
3. Rollback: the previous release, or reverting the change, restores `ring`.
   Clients fall back to X25519 without noticing.

## Open Questions

- Whether OTP 29's client sends a key share for `x25519mlkem768` or only
  for X25519. It changes only whether OTP 29 clients pay a
  HelloRetryRequest, not what is built. Task 4.2 records it if an OTP 29
  is at hand.
