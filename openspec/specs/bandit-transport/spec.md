# Bandit Transport Specification

## Purpose

Allow applications to serve HTTPS through Bandit with Teals as the TLS 1.3
transport while using the standard Plug and WebSock interfaces.

## Requirements

### Requirement: Opt-in Bandit listener

A host SHALL be able to start a standard Bandit HTTPS child with the Teals
transport, certificate and key paths, and normal listener settings. The
listener SHALL fail to start with invalid TLS configuration. Teals SHALL
continue to work without Bandit or Thousand Island installed, and starting
Teals alone SHALL leave listener startup to the host.

#### Scenario: HTTPS listener binds

- **WHEN** a host starts a Bandit child with valid Teals transport options and port zero
- **THEN** the listener reports its assigned port and a TLS client can reach the configured Plug

#### Scenario: Invalid configuration fails startup

- **WHEN** a host starts the child with a missing certificate or mismatched key
- **THEN** startup fails with a configuration error and leaves no listener running

#### Scenario: A consumer only installs Teals

- **WHEN** a Mix project with no Bandit or Thousand Island dependency compiles and starts Teals
- **THEN** the core API works and no Teals listener or connection process starts

### Requirement: Bandit uses Teals TLS policy

The listener SHALL offer TLS 1.3 with Teals' fixed key exchange groups and
client preference rules. It SHALL honor Teals client certificate verification
settings and refuse unsupported TLS policy options.

#### Scenario: Hybrid key exchange

- **WHEN** a client offers a valid `X25519MLKEM768` share as its first choice and requests a Plug endpoint
- **THEN** the client observes `X25519MLKEM768` and a successful HTTPS response

#### Scenario: Classical fallback

- **WHEN** a client offers only X25519 and requests the same endpoint
- **THEN** the client observes X25519 and a successful HTTPS response

#### Scenario: Failure stays local to the connection

- **WHEN** a client offers only TLS 1.2 or stalls beyond the configured handshake timeout
- **THEN** its connection closes, the Plug is never invoked for that client, and a later TLS 1.3 client can still get a response

#### Scenario: Unsupported TLS policy

- **WHEN** an operator supplies an unsupported TLS policy option such as an OTP client verification callback
- **THEN** startup fails with an error identifying the unsupported option

### Requirement: Standard HTTPS protocol handling

Bandit SHALL serve HTTP/1.1 and HTTP/2 according to its enabled protocols.
Teals SHALL advertise the corresponding ALPN values and the Plug SHALL
receive a connection with scheme `:https`.

#### Scenario: HTTP/1.1 keep-alive

- **WHEN** a TLS client negotiates HTTP/1.1 or sends an HTTP/1.1 request without ALPN to a listener with HTTP/1 enabled
- **THEN** it can send two requests on one connection and both requests report scheme `:https`

#### Scenario: HTTP/2 via ALPN

- **WHEN** a client negotiates `h2` with HTTP/2 enabled
- **THEN** the listener answers an HTTP/2 request and the Plug reports scheme `:https`

#### Scenario: Protocol is disabled

- **WHEN** the host disables HTTP/2 or HTTP/1.1 on Bandit
- **THEN** the corresponding ALPN protocol is absent from the Teals configuration and the disabled protocol is unavailable to clients

#### Scenario: File response

- **WHEN** an HTTP/1.1 Plug response sends a file slice larger than a transport read chunk
- **THEN** the client receives the exact requested slice over TLS

### Requirement: Client certificate in Plug peer data

`Plug.Conn.get_peer_data/1` SHALL return the peer address and the accepted
client leaf certificate in DER when present. A successful anonymous
connection SHALL report `ssl_cert: nil`.

#### Scenario: Verified clients and anonymous peers

- **WHEN** a listener using optional certificate verification handles a client with a trusted certificate and a separate client without a certificate
- **THEN** the first connection reports its own leaf certificate on every request and the second reports `ssl_cert: nil`

#### Scenario: Required client verification

- **WHEN** a client with no certificate or an untrusted certificate connects to a listener that requires a trusted client certificate
- **THEN** the handshake fails before the request reaches the Plug

### Requirement: WebSocket and connection shutdown

An HTTP/1.1 WebSocket upgrade SHALL exchange frames through Bandit's WebSock
interface. A peer's TLS `close_notify` SHALL finish the Bandit connection once
queued output drains. A TLS error or a truncated connection SHALL terminate
the handler. These semantics apply only to the Bandit transport.

#### Scenario: WebSocket exchanges frames

- **WHEN** a client upgrades an HTTP/1.1 connection through a Plug
- **THEN** it can exchange multiple text and binary frames with the WebSock handler

#### Scenario: Peer sends close_notify

- **WHEN** a WebSocket client sends TLS `close_notify` without a WebSocket Close frame while Bandit's read timeout is infinite
- **THEN** the WebSock handler terminates promptly and the client receives the TLS close response

#### Scenario: Server sends a Close frame

- **WHEN** the WebSock handler sends a Close frame then terminates
- **THEN** a reading client receives the frame before the TLS `close_notify`

#### Scenario: TCP terminates without close_notify

- **WHEN** a client truncates a connection while Bandit is waiting in active-once mode
- **THEN** the handler terminates promptly and the listener continues serving new clients
