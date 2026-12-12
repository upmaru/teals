# Tasks

## 1. Standalone API

- [x] 1.1 Add AWS-LC key generation, reload, signing and verification in teals_core. Check the persistence format and binary round trip in Cargo tests and verify both lockfiles.
- [x] 1.2 Expose the signing resource and operations through Rustler and Teals.MLDSA65. Document the API and build requirements and run ExUnit coverage of reload, malformed inputs and wrong signatures.
- [x] 1.3 Verify an independent known-answer vector and check fresh Teals signatures with an independent implementation. Record the source and how to repeat the check.

## 2. Qualification

- [x] 2.1 Exercise the public API on OTP 27 on macOS and Linux and record the environments and results. Run mise run check including the existing TLS tests and strict OpenSpec validation.

### Local evidence (2026-12-12)

Both runs used source-built NIFs with Rust 1.100.0, Elixir 1.19.5 and
Node.js 26.10.0 (OpenSSL 3.5.8). All seven tests in
`test/teals/ml_dsa_65_test.exs` passed on both platforms, including Wycheproof
cases 2 and 3 and independent verification of empty and binary messages.

- macOS 27.2.1 arm64, OTP 27.3.4.16. `mise run check` passed, including
  36 teals_core tests, one fuzz harness test, ExUnit (229 tests, zero
  failures, seven excluded) and strict OpenSpec validation. The README
  example also ran in a separate VM.
- Debian 12 arm64 container, OTP 27.3.4.17. Ran the focused ExUnit file.
  A separate BEAM loaded the native library built before adding the new
  entry points. All five public operations returned `{:error, :unavailable}`.

These runs did not qualify published artifacts.

## 3. Review follow-up

- [x] 3.1 Limit repeated native load failures and document scheduling costs for large messages. Verify retry and recovery in an isolated BEAM and run `mise run check`.

On macOS arm64 with OTP 27.3.4.16, `mise run check` passed after the review
changes (230 ExUnit tests, zero failures, seven excluded). In a separate
BEAM, 25 consecutive attempts with the NIF absent generated one warning.
After restoring the library, an immediate attempt returned `:unavailable`
and the next one after 5.1 seconds succeeded.
