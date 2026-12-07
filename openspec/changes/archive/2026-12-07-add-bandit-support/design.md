# Design

## Context

Teals owns a raw TCP socket in an Elixir connection process and uses its NIF
to handle TLS. After a passive handshake the caller owns the logical TLS
socket. The existing Ranch adapter uses Teals-specific active-mode messages.
Bandit 1.15.0 delegates to Thousand Island 1.6.0, which calls the configured
transport for the listener, socket handoff, handshake, and I/O. Its stock
handler matches `:tcp` and `:ssl` data, close, and error messages directly.
Bandit takes the Plug scheme from the transport's `secure?/0` result and
selects protocols using ALPN and the first bytes of the request.
[Bandit listener source](https://github.com/mtrudel/bandit/blob/main/lib/bandit.ex)
and [Thousand Island transport contract](https://thousand-island.hexdocs.pm/ThousandIsland.Transport.html).

## Goals / Non-Goals

**Goals**

- Integrate through the public transport and Bandit child options. Keep socket
  ownership, TLS state, and close behavior in the existing Teals connection.
- Exercise the real Bandit and Plug request path with verified TLS clients.

**Non-goals**

- HTTP/3, Phoenix-specific endpoint changes, custom raw protocol takeover,
  and expanding Teals' TLS options.

## Decisions

### Use the regular Bandit HTTPS child

The caller supplies `scheme: :https`, `certfile`, `keyfile`, and
`thousand_island_options: [transport_module: Teals.ThousandIsland]`. Bandit
runs its HTTPS options through `Plug.SSL.configure/1` before it passes them to
the chosen transport. Real certificate paths satisfy that validation and
supply the identity Teals uses. The transport splits listener TCP options
from TLS options, builds one `Teals.Config` before binding, and takes ALPN
from Bandit's `alpn_preferred_protocols`. A nested `teals: [verify: ..., cacertfile: ...]`
inside `transport_options` carries Teals-specific verification settings.
Reject user-supplied ALPN overrides and unsupported TLS settings explicitly.
Account for the OTP SSL defaults that Plug injects and keep them out of
the TCP options and Teals policy. Use Bandit's normal handler and supervision
so the example can be adopted as a regular child.

### Adapt the Thousand Island socket lifecycle

The listener wraps a passive binary TCP socket and the shared configuration.
`accept/1` returns a passive TCP socket carrying that configuration. Thousand
Island calls `controlling_process/2` and `peername/1` on the accepted socket
before running the handshake in the connection handler. Implement both
handshake callbacks and pass the configured Thousand Island timeout through
to Teals. The TLS socket returned after handshaking is the same term Bandit
will receive in active messages. Close and address callbacks handle the
socket forms on which Thousand Island calls them.

Delegate post-handshake send, receive, close, shutdown, certificate, and ALPN
operations to Teals. Use `Teals.peercert/1` directly for Bandit's DER and
anonymous peer cases. Provide only known TLS metadata, including the TLS 1.3
version, through `connection_information/1`. Use the existing TCP socket for
TCP address information and stats and keep TLS option reporting consistent
with the logical socket. A server-only transport reports unsupported
upgrades using Thousand Island's callback result. For HTTP/1 file responses,
read bounded file chunks and send them through Teals, closing the file on
success or failure. The Bandit adapter has no dependency on Ranch's sendfile
helper.

### Emit the active messages Bandit consumes

Select an internal SSL notification mode for Bandit sockets at handshake.
The existing Teals connection process delivers `{:ssl, socket, data}`,
`{:ssl_closed, socket}`, and `{:ssl_error, socket, reason}` with its normal
ordering and active-once behavior. The public Teals handshake defaults to
the current message format. Keep mailbox transfer consistent with the
socket's selected format if the logical owner changes. Use the existing
`half_close: false` semantics for Bandit from the start of the handshake.
Thousand Island treats peer close as terminal for the handler. Reusing
Teals' close handling lets previously queued writes drain and lets the
handler terminate without waiting for a read timeout. The adapter needs
no forwarding process or custom Bandit handler.

### Qualify the dependency pair before advertising support

Make the transport conditional on Thousand Island being available, matching
the existing optional adapters. Add Bandit to the integration test
environments and first qualify Bandit 1.15.x with Thousand Island 1.6.x.
Verify the documented installation and child configuration in a fresh
consumer. That consumer also establishes that Ranch and Cowboy are optional
for a Bandit deployment.

## Risks / Trade-offs

- Thousand Island's message pattern and Bandit's SSL option preprocessing are
  compatibility boundaries. Exercise the normal child and active receive
  paths using the documented version pair in CI.
- A short HTTP exchange can succeed even when notifications or cleanup are
  wrong. Use keep-alive, HTTP/2, WebSockets, and disconnect tests with a
  long or infinite read timeout. Cover silent or refused handshakes and
  check that the listener keeps accepting.
- Bandit connections use full-close behavior on TLS EOF. Applications that
  need to keep writing after read EOF can use Teals' raw socket interface or
  the Ranch transport documented for that use.

## Migration Plan

Adoption is per listener. A host can switch an existing Bandit HTTPS child
back to Bandit's default transport by restoring its previous listener
configuration and restarting that child.
