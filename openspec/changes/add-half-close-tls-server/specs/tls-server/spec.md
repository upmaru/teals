## ADDED Requirements

### Requirement: Library has no side effects on load

Loading or starting the `:teals` application SHALL NOT create listeners or
connection processes.

#### Scenario: Application starts

- **WHEN** a host starts the `:teals` application
- **THEN** no socket is opened and no connection process runs

### Requirement: Server configuration is built once

`Teals.config/1` SHALL validate the certificate chain, private key, client
verification mode, ALPN protocols and `close_timeout`, and return an opaque
handle or an error. `close_timeout` SHALL default to 1,000 ms. Key material
MUST NOT appear when the handle is inspected or logged.

#### Scenario: Mismatched key

- **WHEN** the private key does not match the certificate
- **THEN** `Teals.config/1` returns an error and no handle

#### Scenario: ALPN as the OTP gateway offers it

- **WHEN** the handle offers ALPN `http/1.1` and a client offers `h2` and
  `http/1.1`
- **THEN** the handshake selects `http/1.1`

### Requirement: TLS 1.3 handshake on an accepted socket

The library SHALL perform a TLS 1.3 server handshake on an accepted
`:gen_tcp` socket within the caller's timeout. It MUST refuse older TLS
versions, and on failure SHALL send the TLS alert where possible and close the
socket.

#### Scenario: TLS 1.2 client

- **WHEN** a client offers only TLS 1.2
- **THEN** the handshake returns an error and the socket is closed

#### Scenario: Silent client

- **WHEN** a client connects and sends nothing until the timeout
- **THEN** the handshake returns a timeout error and the socket is closed

### Requirement: Client certificate modes

With `verify: :required` the library SHALL reject a client that presents no
certificate or one not issued by a configured CA. With `verify: :optional` it
SHALL accept a client with no certificate but reject an untrusted one. With
`verify: :request` it SHALL name no CA, accept a client with no certificate or
any certificate, and MUST reject one whose private key the client does not
prove. With `verify: :none`, the default, it SHALL not ask. An accepted leaf
certificate SHALL be available as DER.

#### Scenario: Self-signed certificate in request mode

- **WHEN** an `incus` or Docker client presents a self-signed certificate
- **THEN** the handshake succeeds and `peercert/1` returns it

#### Scenario: Certificate shapes OTP accepts in request mode

- **WHEN** a client presents an X.509 version 1 certificate, one with an
  unknown critical extension, an expired one or one not yet valid, and proves
  its key
- **THEN** the handshake succeeds and `peercert/1` returns it

#### Scenario: Supported client keys in request mode

- **WHEN** a client's certificate has an ECDSA P-256 or P-384, Ed25519, or RSA
  key of 2048 to 8192 bits
- **THEN** the handshake succeeds and `peercert/1` returns it

#### Scenario: Client key the provider cannot verify

- **WHEN** a client's only certificate has a P-521, Ed448 or RSA-PSS key
- **THEN** the server's certificate request does not offer a scheme for it, and
  a client that sends no certificate is accepted as having none

#### Scenario: Certificate without its key

- **WHEN** a client presents a certificate and signs with a different key
- **THEN** the handshake fails

#### Scenario: Trusted client certificate

- **WHEN** a client presents a certificate issued by a configured CA
- **THEN** the handshake succeeds and `peercert/1` returns that leaf in DER

#### Scenario: Missing certificate when required

- **WHEN** verification is required and the client presents none
- **THEN** the handshake fails with a certificate-required alert

#### Scenario: No client certificate

- **WHEN** a connection completes without a client certificate
- **THEN** `peercert/1` returns `{:error, :no_peercert}`

### Requirement: Ordered and bounded data transfer

Data SHALL arrive in order and unmodified in both directions. One `send` call's
bytes MUST NOT interleave with another's. When the peer does not read, `send`
SHALL block instead of queueing without bound, and receiving MUST continue. A
record that fails to decrypt or parse SHALL end the TLS connection with the
alert at once. The data of the records before it SHALL stay available to
`recv` and active mode until the owner has taken it, and the failure SHALL be
reported after that data.

#### Scenario: Peer writes before reading

- **WHEN** both sides transfer 32 MiB and the peer reads only after writing
- **THEN** both transfers complete

#### Scenario: Peer stops reading

- **WHEN** the peer stops reading during a large send
- **THEN** the send blocks and queued ciphertext stays near the configured mark

#### Scenario: Corrupted record

- **WHEN** a record fails to decrypt after records that arrived intact, in the
  same TCP read or earlier
- **THEN** the owner reading the socket receives the data of those records,
  then the failure once, and the client receives the alert

#### Scenario: Corrupted record after more data than the owner takes at once

- **WHEN** a bounded `recv` or an `active: 1` owner takes less than the data
  that arrived with a record that fails to decrypt
- **THEN** sending fails at once, the rest of the data is returned by later
  reads, and the failure is reported after it

#### Scenario: Send timeout

- **WHEN** a send cannot progress within `send_timeout`
- **THEN** it returns an error, and closes the connection if
  `send_timeout_close` is set

### Requirement: Socket ownership

The socket SHALL support passive and active (`once`, `true`, `N`) reading and
`controlling_process/2`, which MUST NOT lose or reorder queued messages.
Active-mode messages SHALL go only to the controlling process. Any process
SHALL be able to call `send`, `setopts`, `shutdown`, `close`, `peername` and
`sockname`.

#### Scenario: Ownership moves with data queued

- **WHEN** messages are queued for the owner and ownership is transferred
- **THEN** the new owner receives all of them in order

#### Scenario: Writer process is not the owner

- **WHEN** one process owns the socket in active mode and another sets
  `send_timeout`, sends and shuts down writing
- **THEN** each call succeeds and the owner keeps receiving data

### Requirement: Owner exit closes like close/1

When the owner exits, the connection SHALL accept no more data, send what was
already accepted and `close_notify`, and close the TCP socket within
`close_timeout`.

#### Scenario: Owner exits right after sending

- **WHEN** the owner sends a response and exits without calling `close/1`
- **THEN** a reading client receives the whole response, then `close_notify`

#### Scenario: Owner killed while the peer does not read

- **WHEN** the owner is killed while the peer has stopped reading
- **THEN** the TCP connection is closed within `close_timeout`
