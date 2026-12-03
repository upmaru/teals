## ADDED Requirements

### Requirement: One listener serves every kind of gateway traffic

A single Ranch listener using `Teals.Ranch`, `:cowboy_clear` and
`Teals.Cowboy.StreamHandler` SHALL serve, at the same time, plain HTTP
requests, Cowboy WebSockets, and raw `switch_protocol` takeovers whose socket
moves to another process. Each SHALL see the same client certificate for a
given connection, and each SHALL keep its own close behaviour.

#### Scenario: Mixed traffic on one listener

- **WHEN** clients concurrently send keep-alive HTTP requests, hold a
  WebSocket, and run a raw takeover that half-closes after its upgrade
- **THEN** the HTTP requests are answered, the WebSocket ends on
  `close_notify`, and the raw takeover's reply after read EOF reaches its
  client

#### Scenario: Docker CLI attached exec through a raw takeover

- **WHEN** the Docker CLI runs `exec -i` with redirected stdin through a raw
  takeover relayed to an engine that writes after reading stdin EOF
- **THEN** the CLI receives all of that output

#### Scenario: Certificate on each kind of request

- **WHEN** one client certificate is used for an HTTP request, a WebSocket and
  a raw takeover on separate connections
- **THEN** `:cowboy_req.cert/1` returns that certificate in all three

### Requirement: Accepts the clients of an OTP gateway configuration

A listener configured with `verify: :request`, ALPN `http/1.1` and the
gateway's existing certificate and key files SHALL complete handshakes with the
clients an OTP `:ssl` gateway accepts with TLS 1.3, `verify_peer`, an
accept-anything `verify_fun`, `certificate_authorities: false` and
`fail_if_no_peer_cert: false`: clients with any self-signed certificate whose
key they prove, and clients with none.

#### Scenario: Incus and Docker CLIs on one listener

- **WHEN** the `incus` CLI and the Docker CLI each connect with their own
  self-signed client certificate
- **THEN** both handshakes succeed, with ALPN `http/1.1` when the client
  offers it and without ALPN when it offers none, and each certificate is
  reported in DER

#### Scenario: Docker CLI trusts the server certificate as its CA

- **WHEN** the Docker CLI's CA file is the listener's own self-signed
  certificate and it dials an address named in that certificate
- **THEN** the CLI completes the handshake

#### Scenario: Bearer client without a certificate

- **WHEN** an HTTP client presents no certificate
- **THEN** the handshake succeeds and its requests report no certificate

#### Scenario: Server identity types

- **WHEN** the listener is configured with the gateway's default ECDSA P-384
  identity, or an operator identity with an ECDSA P-256 or P-384, an Ed25519,
  or an RSA key of 2048 to 4096 bits, in SEC1, PKCS#1 or PKCS#8 form, with or
  without an issuing chain
- **THEN** `Teals.config/1` accepts it and clients complete a handshake

#### Scenario: Unsupported server key

- **WHEN** the configured identity has an ECDSA P-521, Ed448 or RSA-PSS key,
  or an RSA key under 2048 or over 4096 bits
- **THEN** `Teals.config/1` returns an error that names the unsupported key
