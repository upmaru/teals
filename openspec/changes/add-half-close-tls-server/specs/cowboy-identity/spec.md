## ADDED Requirements

### Requirement: Cowboy HTTP/1.1 over the transport

A Cowboy HTTP/1.1 listener using `:cowboy_clear` and `Teals.Ranch` SHALL serve
requests with the scheme `https`. `cowboy` MUST remain an optional dependency.

#### Scenario: Keep-alive requests

- **WHEN** a client sends two requests on one connection
- **THEN** both are answered

### Requirement: Client certificate in the usual place

With `Teals.Cowboy.StreamHandler` configured, `:cowboy_req.cert/1` and
`Plug.Conn.get_peer_data/1` SHALL return the accepted leaf certificate in DER
for every request on the connection, or none. It MUST NOT return a certificate
the TLS handshake did not accept, or one from another connection.

#### Scenario: Client with a certificate

- **WHEN** a client with an accepted certificate sends two requests
- **THEN** both requests report the same certificate to Cowboy and to Plug

#### Scenario: Anonymous client

- **WHEN** the client has no certificate
- **THEN** Cowboy reports `undefined` and Plug reports `nil`

#### Scenario: Handler not configured

- **WHEN** the stream handler is not configured
- **THEN** no certificate is reported

### Requirement: Half-close survives a raw connection takeover

After a `switch_protocol` to any module other than `cowboy_websocket`, the
socket SHALL keep half-close, and the process that reads it SHALL learn of read
EOF, even if it arrived before the takeover, and SHALL be able to send.

#### Scenario: Client half-closes before takeover

- **WHEN** a client sends `close_notify` right after an upgrade request
- **THEN** the new owner receives the read-EOF message and its reply reaches the
  client
