# Design

## Context

Rustls already brings in aws-lc-rs 1.19.0. OTP 27 applications need the same
signature API across platforms. The TLS certificate algorithm list is explicit.

## Goals / Non-Goals

Keep the signing resource separate from TLS configuration and usable across
processes. Exclude HashML-DSA, algorithm selection, certificate changes, key
storage, wire encoding and application-specific assertion formats.

## Decisions

- Depend directly on aws-lc-rs in teals_core with the existing backend. Use
  its safe ML-DSA-65 interfaces for key generation, parsing, signing and
  verification. A second provider would duplicate native dependencies.
- Generate a handle plus a one-time PKCS#8 v1 DER export. Accept the canonical
  seed form from RFC 9881 section 6. The algorithm identifier distinguishes
  keys that would be ambiguous as bare 32-byte seeds. The loaded resource
  has no export operation. Keep expanded keys native.
- Expose generate_key/0, load_key/1, public_key/1, sign/2 and verify/3 in
  Teals.MLDSA65. Use tagged success tuples for values and :ok for verification.
  Validate types, raw sizes and resource identity. Map provider failures to
  errors without including caller data.
- Keep the Rustler layer thin. Schedule cryptographic operations on dirty CPU
  schedulers because signing time varies and messages can exceed TLS record
  limits. Pass binaries by reference. No native file or socket access.
- After a failed native load callback, record a monotonic retry deadline in
  a single node-local persistent term. Check for a loaded module first so
  recovery is immediate when another caller loads it. A short delay avoids
  repeated warnings without permanently caching failure. Normal startup
  and successful calls create no state. Concurrent initial callers can race.

## Risks / Trade-offs

- The caller receives secret DER in BEAM memory at generation. Document
  secure persistence and the limits of erasure. Never log private bytes.
- A stale NIF can lack these functions. Provide unavailable stubs and document
  how to build or install matching artifacts.
- A round trip can conceal framing errors. Check a fixed external vector and
  verify fresh signatures independently without comparing signature bytes.
