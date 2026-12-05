## ADDED Requirements

### Requirement: Hybrid post-quantum key exchange is offered

The server SHALL support the TLS 1.3 key exchange groups `X25519MLKEM768`,
X25519, secp256r1 and secp384r1, and no others. `X25519MLKEM768` SHALL
use the combination defined in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
for TLS codepoint 0x11EC.

#### Scenario: Client that prefers the hybrid

- **WHEN** a client lists `X25519MLKEM768` first and sends a key share for
  it, as a Go 1.24 or later client does by default
- **THEN** the handshake completes with `X25519MLKEM768`, without a
  HelloRetryRequest

#### Scenario: Client that offers only the hybrid

- **WHEN** a client offers `X25519MLKEM768` as its only group
- **THEN** the handshake completes with `X25519MLKEM768`

#### Scenario: Corrupted key share for the selected hybrid group

- **WHEN** the server selects `X25519MLKEM768` and the client's key share
  for that group has the wrong length or an invalid ML-KEM encapsulation key
- **THEN** the handshake fails with an `illegal_parameter` alert and an
  error, and nothing panics

### Requirement: The client's preference chooses the group

The server SHALL choose the first group in the client's `supported_groups`
that it supports, as it does for classical groups. It SHALL send a
HelloRetryRequest only when the client sent no key share for that group.
A client that offers only classical groups SHALL negotiate as it did before
the hybrid was offered.

#### Scenario: Client that prefers X25519

- **WHEN** a client lists X25519 before `X25519MLKEM768`, as OTP 27 and
  OTP 28 `ssl` do by default, and sends an X25519 key share
- **THEN** the handshake completes with X25519, without a HelloRetryRequest

#### Scenario: Invalid share for an unselected hybrid group

- **WHEN** a client lists X25519 first and sends a well-formed ClientHello
  with a valid X25519 share and an invalid `X25519MLKEM768` share
- **THEN** the handshake completes with X25519, without a HelloRetryRequest

#### Scenario: Classical-only client

- **WHEN** a client offers only X25519, secp256r1 or secp384r1
- **THEN** the handshake completes with the group it prefers, as before
  this change

#### Scenario: Hybrid preferred without a key share

- **WHEN** a client lists `X25519MLKEM768` first but sends only an X25519
  key share
- **THEN** the server sends a HelloRetryRequest for `X25519MLKEM768` and the
  handshake completes with it

#### Scenario: No group in common

- **WHEN** a client offers none of the supported groups
- **THEN** the handshake fails with a TLS alert and an error

### Requirement: The group set is not configurable

`Teals.config/1` SHALL NOT take an option that selects key exchange groups.
Every configuration SHALL offer the same set, and the documentation SHALL
list it. Offering the hybrid SHALL NOT change which certificate key types
or client certificates a configuration accepts.

#### Scenario: Group option given

- **WHEN** `Teals.config/1` is called with an option naming key exchange
  groups
- **THEN** it returns `{:error, {:unknown_option, name}}`, as for any unknown
  option

#### Scenario: Key types unchanged

- **WHEN** a configuration is built with an ECDSA P-521 identity, or a
  client in `:request` mode holds only a P-521 key
- **THEN** the identity is refused and the client is sent as no
  certificate, as before this change
