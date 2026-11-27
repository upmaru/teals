## Why

TLS 1.3 lets each side close its own write direction: `close_notify` ends what
the sender will send, not what it can receive. OTP `:ssl` ends the whole
session when the peer's `close_notify` arrives, so a server cannot send the rest
of its reply ([erlang/otp#12296](https://github.com/erlang/otp/issues/12296)).
Protocols that hijack an HTTP connection into a byte stream, such as the Docker
Engine API's attach and exec and Incus's SFTP and NBD upgrades, depend on the
reply still arriving.

Because of this, a gateway that serves Incus over OTP `:ssl` cannot also serve
Docker. One TLS gateway, with one implementation for both, needs a TLS server
that keeps half-close.

Prototypes showed that rustls reports the peer's `close_notify` as read EOF and
keeps sending, with Elixir owning the socket.

## What Changes

- First use: one TLS gateway listener that serves an Incus-style API and the
  Docker Engine API at Docker's own paths, with one identity and per-certificate
  scopes, replacing an existing OTP `:ssl` listener by configuration, with
  rollback. It removes the reason for a separate local Docker socket.
- First gate: the real Docker CLI's hijacked streams keep their output after
  stdin EOF over this library, before the rest is built.
- A new library, `:teals`: a TLS 1.3 server upgrade for an accepted
  `:gen_tcp` socket, with an `:ssl`-like API and half-close.
- rustls 0.23 behind a Rustler NIF that performs no I/O.
- Client certificates either verified against a CA, or only requested and
  reported so the application can trust them by fingerprint.
- A per-socket switch that makes the peer's `close_notify` end the connection,
  for protocols without half-close.
- An optional `ranch_transport` implementation.
- An optional Cowboy stream handler that makes the client certificate readable
  through Cowboy and Plug as usual, and ends WebSockets on the peer's
  `close_notify` while raw takeovers keep half-close.
- Precompiled NIFs, so users do not need a Rust toolchain.

Not in this change: a TLS client, TLS 1.2, HTTP/2, SNI with several
certificates, certificate revocation, session resumption guarantees, routing
between APIs, and the changes in consumer repositories (listed in the design).

## Capabilities

### New Capabilities

- `tls-server`: configuration, handshake, client certificates, data transfer,
  ownership and errors.
- `tls-half-close`: the two directions end independently, unless turned off for
  a socket.
- `ranch-transport`: use as a Ranch listener's transport.
- `cowboy-identity`: serve Cowboy HTTP/1.1 and expose the client certificate.
- `cowboy-websocket`: Cowboy WebSockets over the transport.
- `shared-gateway`: one listener serving plain HTTP, WebSockets and raw
  takeovers, configured like the OTP gateway it replaces.
- `native-packaging`: how the native code is built, checked and delivered.

### Modified Capabilities

None. This is the first change.

## Impact

- New dependencies: `rustler_precompiled`; `rustler` for source builds;
  `ranch` and `cowboy` as optional dependencies.
- Native code runs inside the BEAM. A memory fault in it stops the whole VM,
  and on a unified gateway that ends Incus and Docker traffic together.
- The maintainer takes on releases for rustls and `ring` security advisories.
- The Cowboy integration is tested against specific Cowboy versions.
- Consumers that match on `:ssl` message tags for the client socket need their
  own change: the Incus gateway library's raw relay and the Docker relay
  library's Cowboy stream.
