# Proposal

## Why

Applications on OTP 27 need to sign and independently verify binary request
assertions and trailers without opening a TLS connection. Issue #42 asks for
a common ML-DSA-65 API for signers and verifiers.

## What Changes

- Add `Teals.MLDSA65` for generating and loading signing keys, obtaining raw
  public keys, signing binaries and verifying detached signatures.
- Use pure ML-DSA-65 with an empty context. Callers own framing and encoding.
- Document persistence, error returns and native requirements. Test against
  independent data and an independent verifier on OTP 27.

## Capabilities

### New Capabilities

- `ml-dsa-65` covers standalone key management and detached signatures.

### Modified Capabilities

None.

## Impact

Reuse the locked AWS-LC provider through teals_core and the existing Rustler
NIF. This adds native entry points and requires a matching native build.
TLS negotiation, certificates, transports and application startup stay unchanged.
