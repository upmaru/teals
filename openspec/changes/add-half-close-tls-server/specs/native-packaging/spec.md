## ADDED Requirements

### Requirement: Users do not need a Rust toolchain

Releases SHALL provide precompiled NIFs for the supported targets
`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and
`aarch64-unknown-linux-gnu`, verified by checksum before loading, and SHALL
still allow a build from source.

#### Scenario: Supported target

- **WHEN** a project on a supported target without Rust adds `:teals`
- **THEN** it compiles and completes a handshake

#### Scenario: Other target

- **WHEN** a project on another target with Rust installed adds `:teals` and
  forces a source build
- **THEN** it compiles from source and completes a handshake

#### Scenario: Altered artifact

- **WHEN** a downloaded artifact does not match its checksum
- **THEN** compilation fails

### Requirement: Native code is constrained

The NIF crate SHALL forbid `unsafe` code of its own, MUST NOT perform I/O, and
SHALL bound the data processed in one call on a normal scheduler. Handshake
input SHALL be processed on dirty CPU schedulers.

#### Scenario: Unsafe block added

- **WHEN** an `unsafe` block is added to the crate
- **THEN** the build fails

#### Scenario: Large input

- **WHEN** more than 64 KiB is pending for one direction
- **THEN** it is processed over several calls

### Requirement: A panic does not stop the VM

The NIF SHALL be built with `panic = "unwind"` in every profile. A Rust panic
in a NIF call SHALL surface as an Erlang exception in the calling process, end
only that connection, and leave the VM and other connections running.

#### Scenario: Forced panic

- **WHEN** a test-only build triggers a panic inside a NIF call
- **THEN** the calling process gets an exception, the connection closes, and
  another connection on the same listener keeps transferring data

#### Scenario: Abort profile

- **WHEN** a profile sets `panic = "abort"`
- **THEN** the canonical check fails

### Requirement: Native input is fuzzed and sanitized

The input path (handshake and record processing, including data after
`close_notify`) SHALL be fuzzed with `cargo-fuzz` in CI for a bounded time on
every change and for longer before a release. The NIF test suite SHALL also run
under AddressSanitizer with instrumentation of Rust and the TLS provider's
C code, when present.

#### Scenario: Corrupted records

- **WHEN** the fuzzer feeds random, truncated, corrupted and replayed records
- **THEN** every call returns a value or an error and none panics or faults

#### Scenario: Sanitizer finding

- **WHEN** AddressSanitizer reports a fault during the test suite
- **THEN** the CI check fails

### Requirement: Dependencies are checked

CI SHALL check Rust dependencies for security advisories and run the
interoperability cases against a non-OTP TLS client before a release.

#### Scenario: Advisory published

- **WHEN** a dependency has a known advisory
- **THEN** the CI check fails
