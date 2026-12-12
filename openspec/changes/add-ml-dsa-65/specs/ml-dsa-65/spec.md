# Spec Delta

## Purpose

Allow OTP 27 applications to sign and verify binary messages independently of any TLS connection.

## ADDED Requirements

### Requirement: Persistable standalone signing keys
Teals SHALL generate an ML-DSA-65 key pair, returning an opaque signing handle and an unencrypted seed-form PKCS#8 v1 DER binary for persistence. It SHALL load that format and expose the 1,952-byte raw public key from either handle without a socket or listener.

#### Scenario: Reload a key
- **WHEN** the caller loads the generated DER and signs with the new handle
- **THEN** both handles yield the same public key and the original public key verifies the signature

#### Scenario: Reject unrelated key material
- **WHEN** the caller loads truncated DER, DER with trailing bytes, a bare seed or an Ed25519 key
- **THEN** loading returns `{:error, :invalid_private_key}`

### Requirement: Detached pure ML-DSA-65
Teals SHALL sign exact binary messages with pure FIPS 204 ML-DSA-65 and an empty context and verify raw 3,309-byte detached signatures with raw public keys. It MUST leave domain separation and encoding to the caller. Signatures may be randomized.

#### Scenario: Interoperate on binary input
- **WHEN** a caller signs an empty message or a binary containing embedded zero bytes
- **THEN** an independent implementation can verify the signature on those exact bytes and Teals accepts a valid independent vector

#### Scenario: Reject a forgery
- **WHEN** the message changes, a different public key is used or the signature is corrupted or truncated
- **THEN** verification returns `{:error, :invalid_signature}`

### Requirement: Fail closed
Teals SHALL return documented tagged errors for malformed inputs or unavailable native support without terminating the VM or falling back to a different algorithm. TLS group selection and certificate handling MUST stay unchanged.

#### Scenario: Invalid argument
- **WHEN** a caller passes a forged handle, a non-binary message or an Ed25519 public key
- **THEN** the operation returns a tagged error and subsequent valid operations still work

#### Scenario: Missing implementation
- **WHEN** the loaded native library lacks ML-DSA-65 support
- **THEN** the API returns `{:error, :unavailable}`

#### Scenario: Native module fails to load
- **WHEN** the native module's load callback fails
- **THEN** subsequent calls return `{:error, :unavailable}` without repeating the failed load for five seconds
- **AND** a successfully loaded module is usable immediately, even during that interval
- **AND** the next call after the interval can retry if the module remains unloaded
