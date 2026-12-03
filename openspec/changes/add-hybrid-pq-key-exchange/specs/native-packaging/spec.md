## ADDED Requirements

### Requirement: Release artifacts carry their own crypto library

Each precompiled NIF SHALL contain the crypto library pinned by the
lockfile, linked statically, and SHALL NOT link a crypto library installed
on the build machine or the host. Building a release artifact for a
supported target SHALL need a C compiler and the pinned Rust toolchain, and
no other build tool. The artifact SHALL export no crypto library symbols.

#### Scenario: System crypto library on the build machine

- **WHEN** a release artifact is built on a machine with an AWS-LC or
  OpenSSL installation visible to the build
- **THEN** the artifact links only the bundled library and loads on a host
  without that installation

#### Scenario: Missing build tool

- **WHEN** a release build for a supported target would need CMake
- **THEN** the build fails instead of using it

#### Scenario: Linux artifact glibc

- **WHEN** a Linux release artifact is built
- **THEN** the build reports the newest glibc symbol version it needs, and
  that version is the one the documentation states

### Requirement: The crypto library's native code is checked

The crypto library's C code SHALL be compiled with AddressSanitizer in the
sanitizer run, and the run SHALL fail if it was not instrumented. Fuzzing
SHALL exercise handshakes that negotiate the hybrid group as well as
classical ones. Dependency checks SHALL cover the crypto library's
crates for licences and advisories.

#### Scenario: Uninstrumented crypto library

- **WHEN** the sanitizer run links a crypto library built without
  AddressSanitizer
- **THEN** the run fails before running tests

#### Scenario: Hybrid handshake under fuzzing

- **WHEN** the fuzz targets run
- **THEN** their inputs include handshakes offering `X25519MLKEM768`, and
  every call returns a value or an error with no panic or fault

#### Scenario: Crypto library advisory

- **WHEN** an advisory is published for the crypto library's crates
- **THEN** the CI dependency check fails
