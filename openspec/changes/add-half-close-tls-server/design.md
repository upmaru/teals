## Context

See the proposal for the problem. The constraints that shape this design:

- rustls is sans-I/O: bytes go in, plaintext and bytes to send come out. It
  never touches the socket.
- rustls output must reach the wire in the order it was produced, and reads can
  produce output too (handshake messages, alerts, KeyUpdate replies).
- Ranch gives `handshake` only the accepted socket and a timeout, so TLS
  configuration must travel with the socket.
- Cowboy 2.21.0 reads the peer certificate only when the transport's name is
  `ssl`, and then calls `ssl:peercert/1` itself.
- Gateway code reads that certificate through `:cowboy_req.cert/1` or
  `Plug.Conn.get_peer_data/1`.
- `cowboy_http` logs and ignores a message it does not know, and ends the
  connection on the transport's "closed" message.
- `cowboy_websocket` ends the connection on the transport's "closed" message and
  passes any message it does not know to the handler's `websocket_info/2`. It
  arms the socket with `active: N`, rearms on the passive message, and exits
  without calling `close/1`, so its last Close frame is still queued when its
  process exits.

The first consumer is **one TLS gateway that serves both an Incus-style API
and the Docker Engine API**, with the same implementation for both. Today such
a gateway runs Incus on OTP `:ssl` and cannot carry Docker, because Docker
clients half-close hijacked streams. One listener carries four kinds of
traffic:

| Traffic | How Cowboy runs it | Half-close matters |
| --- | --- | --- |
| Plain HTTP (Incus REST, Docker REST, other Plug routes) | `cowboy_http` and a Plug or Cowboy handler | no |
| Incus WebSockets (exec, console, events, migration) | `cowboy_websocket` through Plug | no: RFC 6455 has its own closing handshake |
| Incus raw upgrades (SFTP, NBD) | `switch_protocol` to a module that moves the socket to a relay process | yes |
| Docker hijacks (attach, exec, BuildKit `h2c`, WebSocket attach) | `switch_protocol` to a module that moves the socket to a relay process | yes |

Docker's WebSocket attach is relayed as raw bytes, not through
`cowboy_websocket`.

The consumer's target is Docker on the existing gateway listener, at Docker's
own paths (`/_ping`, `/vX.Y/…`, and BuildKit's `/grpc` and `/session`
upgrades), dispatched before the gateway's unknown-path fallback. It has one
endpoint, one TLS identity and one credential lifecycle: each enrolled client
certificate carries a scope (`incus` or `docker`), and revoking a certificate
closes its active Docker streams as it does Incus streams. Docker clients use
the gateway's certificate as their CA. Such a gateway may have planned a
separate local socket for Docker only because OTP could not half-close; this
library is meant to remove that reason.

Both APIs trust self-signed client certificates by fingerprint, decided by the
application after the handshake. The OTP gateway does this with `verify_peer`,
a `verify_fun` that accepts any certificate, `certificate_authorities: false`
and `fail_if_no_peer_cert: false`. Its default identity is ECDSA P-384, and
operators may install their own certificate. It offers TLS 1.3 only and ALPN
`http/1.1`.

Such a host may also promise that authenticated streams end within a few
seconds of a credential's revocation. It enforces that by killing the
processes that own those streams.

## Goals / Non-Goals

**Goals**

- Correct half-close in both directions.
- Bounded memory when either side is slow.
- Reads continue while writes are blocked.
- A transport that Ranch and Cowboy HTTP/1.1 can use unchanged.
- One listener that serves plain HTTP, Cowboy WebSockets and raw takeovers,
  with the client certificate available to all of them.
- A drop-in replacement for an OTP `:ssl` Incus-style gateway listener: same
  port, certificate files, client trust and ALPN, switched by configuration and
  reversible.

**Non-goals**

- Replacing `:ssl` generally. `:teals` is for servers that need half-close.
- Implementing any TLS or cryptography in this repository.
- A TLS client, TLS 1.2, HTTP/2, certificate revocation, several certificates
  chosen by SNI.
- Routing between Incus and Docker, or deciding which client may use which.
  That is the host's dispatch and policy.
- Half-close inside WebSockets.

## Evidence so far

Prototypes ran on macOS 27 arm64 with OTP 27.3.4.16, Elixir 1.19.5, Rust 1.86.0,
rustls 0.23.46 and Rustler 0.37.0, against a Go 1.25.14 client and, for gate
1.1, the Docker 29.8.2 CLI.

**Gate 1.1 passed.** A minimal prototype of this design's transport ran under
`:cowboy_clear` with the stream handler, and Cowboy's `switch_protocol` moved
each hijacked socket to a relay process. Through it, the Docker CLI received
all output a scripted engine wrote after the CLI's stdin EOF, in 8 of 8 cases,
in each of 3 runs. The cases were `exec -i` with 12 B and with 1 MiB of
redirected stdin, `exec` and `run` without stdin, `run -i`, and `attach`. The
1 MiB case returned the input byte for byte plus the final line. OTP `:ssl`
lost all such output in an earlier test with a real engine.

| Tested | Not tested |
| --- | --- |
| Reply after the peer's `close_notify`; server closing its write side first | TCP FIN sent by `shutdown(:write)` |
| All data before `close_notify` delivered before EOF (5 B, 8 MiB) | The full Ranch transport (the gate used a minimal prototype) |
| 32 MiB and two-way transfers with separate owner and writer processes | Several waiting senders, `send_timeout` |
| Truncation (FIN without `close_notify`) reported as an error | KeyUpdate; corrupted or forged records |
| Client certificate required, missing, and from the wrong CA | CA mode with optional certificates |
| Any certificate requested and accepted: `incus` 7.5.1 and Docker 29.8.2 CLIs, no certificate, and one without its key refused | |
| `:request` with every client certificate kind beside OTP (task 1.3): the `incus` CLI's own, Docker's documented RSA-4096, ECDSA P-256 and P-384, Ed25519, RSA-2048, expired, not yet valid, X.509 v1 and an unknown critical extension; P-521, Ed448, RSA-PSS and RSA-1024 differ (decision 7) | Certificates enrolled on a live gateway (generated ones of the same kinds were used) |
| Server identities beside OTP (task 1.3): the gateway's own generator's default, ECDSA P-256 (SEC1) and P-384 (PKCS#8), RSA-2048 (PKCS#1) and RSA-4096 (PKCS#8), EC and RSA chains; P-521 and RSA-1024 refused by rustls | A live host's own files |
| `:request` verifier inside the NIF, certificate read through `:cowboy_req.cert/1` over TLS (gate 1.1) | Plug's `get_peer_data/1` over TLS |
| Docker CLI hijacks over rustls with a Cowboy raw takeover to another process (gate 1.1) | A real dockerd, BuildKit `h2c`, `docker cp`, Compose |
| The Docker CLI accepting the server's own `CA:FALSE` certificate as its CA for `127.0.0.1` (gate 1.1) | Other addresses and operator certificates |
| ALPN `http/1.1` configured; the Docker CLI offers no ALPN and is accepted (gate 1.1) | |
| The `incus` 7.5.1 CLI against `:request` with ALPN `http/1.1`, beside OTP (task 1.5): it offers no ALPN, presents its own certificate on every authenticated connection, and `remote add --accept-certificate`, `query` and `info` work. Its first two connections in `remote add` end with its own bad-certificate alert, before it fetches the server certificate, on both | Incus WebSockets (exec, console) and a real Incus API behind the endpoint |
| Active `once`, passive messages and `controlling_process` in the prototype (gate 1.1) | Read EOF arriving while Cowboy still owns the socket (not observed in the gate) |
| Handshake timings on dirty and normal schedulers | Many connections, memory, load, Linux, x86_64 |
| `cowboy_websocket` and `cowboy_http` 2.21.0 message handling, read from source | Any WebSocket over the transport; `half_close: false`; the switch in the stream handler |
| | One listener serving all four kinds of traffic; owner exit flushing a WebSocket Close frame |

Handshake input processing, median microseconds: ECDSA P-256 40, RSA-2048 345,
RSA-4096 2009 (normal scheduler; Apple M4 Max).

## Decisions

### 1. rustls through a Rustler NIF, Elixir owns the socket

The NIF holds a `ServerConnection` and does no I/O: `feed`, `encrypt`,
`close_write` and queries. Elixir keeps socket ownership, timeouts and
backpressure.

The engine is a plain Rust library crate, `teals_core`, with no Rustler; the
`teals_nif` crate only converts terms and holds resources. A test or fuzz
binary built from a Rustler crate needs the BEAM's `enif_*` symbols, which
Linux linkers refuse to leave unresolved, so the engine's tests and fuzz
targets build against `teals_core`.

Alternatives: OTP `:ssl` cannot do this today. `ex_ssl` (a TLS stack in Elixir
and OTP) is young, describes itself as not security certified, and its server
did not support half-close in 1.0.0. Writing a TLS state machine here is
rejected. A separate proxy process would isolate crashes but add a deployment
unit.

### 2. One connection process and one writer process

The connection process owns the TCP socket and makes every NIF call, which fixes
the order of the ciphertext. A linked writer process does the blocking
`:gen_tcp.send`. The connection process never blocks on the socket.

A single process was tested first and deadlocks when the peer writes before it
reads.

### 3. Backpressure and send atomicity

- Inbound: TCP is read only during the handshake or while the owner wants data
  (a waiting `recv`, or active mode). Input is fed in chunks of at most 64 KiB.
- Outbound: the connection process takes a caller's whole binary and encrypts it
  in 64 KiB chunks, only while the writer queue is below a 512 KiB mark. The
  caller is answered when its last chunk is queued. Sends are served in order,
  so one send's bytes are never mixed with another's.

The prototype split data in the caller and allowed one waiting sender. The
chunking above is new and untested.

### 4. Half-close semantics

| Event | Passive `recv` | Active owner |
| --- | --- | --- |
| Peer's `close_notify`, our write side open | buffered data, then `{:error, :read_closed}` | data, then `{:teals_read_closed, socket}` |
| Both directions ended | `{:error, :closed}` | `{:teals_closed, socket}` |
| TCP ends without `close_notify` | `{:error, :truncated}` | `{:teals_error, socket, :truncated}` |

- A TCP FIN after `close_notify` is orderly and leaves writes open.
- Delivering `{:teals_read_closed, socket}` disarms the socket (as `active:
  :once` does) without a passive message. Each later arm delivers it once more,
  and every passive `recv` returns `{:error, :read_closed}`. This covers EOF
  that `cowboy_http` swallowed before a takeover, whether the takeover keeps the
  socket in Cowboy's process or moves it to another.
- It has its own tag because `cowboy_http` ends the connection on the
  transport's closed tag but ignores an unknown one.
- `shutdown(socket, :write)` queues `close_notify`, then shuts down the TCP
  write side once the writer has sent it, as `:gen_tcp` callers expect.
- `close/1` stops accepting data, sends what is queued and `close_notify`, and
  closes the socket within `close_timeout`, so a peer that stops reading cannot
  hang it.

### 5. Half-close can be turned off per socket

The socket option `half_close` is `true` by default. With `half_close: false`,
the peer's `close_notify` is reported as the end of the connection, as OTP
`:ssl` does: earlier data first, then `{:teals_closed, socket}` or
`{:error, :closed}`. The server's write side is then closed after queued data,
and later sends return `{:error, :closed}`. If read EOF happened before the
option was set, the next arm or `recv` reports the connection closed.

This exists for WebSockets (decision 9). It is a per-socket switch, not a
listener setting, because one listener carries both kinds of traffic.

### 6. Socket ownership and closing

`%Teals.Socket{}` names the connection process and the TCP socket.

- Active-mode messages go to the controlling process.
  `controlling_process/2` moves messages already queued for the old owner to
  the new one.
- Any process may call `send`, `setopts`, `shutdown`, `close`, `peername` and
  `sockname`. Gateway relays send and set `send_timeout` from a writer process
  while another process owns the socket.
- When the owner exits, the connection closes as `close/1` does. Cowboy's
  WebSocket loop and its HTTP processes exit without calling `close/1`, so the
  last response bytes or Close frame are still queued; they are sent within
  `close_timeout`.
- Nothing new is accepted after the owner exits. A host that kills a stream's
  owner on revocation stops the stream at once; only bytes already accepted
  (at most the writer's 512 KiB) are flushed, within `close_timeout`, as kernel
  buffers drain after an `:ssl` socket closes today. A host's revocation bound
  therefore counts from the owner's exit, as it does on `:ssl`. A host that
  wants the TCP close itself inside its bound must leave `close_timeout` of
  room before the bound ends.
- If the connection process fails in a way it can catch, it reports
  `{:teals_error, socket, reason}` before exiting.

### 7. Configuration and handshake

`Teals.config/1` builds a rustls `ServerConfig` once and returns an opaque
handle shared by all connections. Key material stays inside the handle, so it
does not appear in Ranch's options or logs. It also holds `close_timeout`
(default 1,000 ms, the same as Cowboy's default `linger_timeout`). Handshake
input runs on dirty CPU schedulers; later calls run on normal schedulers with
64 KiB caps.

Only TLS 1.3 is offered. TLS 1.2 treats `close_notify` as closing both
directions. The crypto provider is `ring`, the one that was tested.

Client verification has four modes:

| `verify` | Asks for a certificate | Accepts | Who decides trust |
| --- | --- | --- | --- |
| `:none` | no | everyone | application, by other means |
| `:request` | yes, naming no CA | none, or any certificate whose key is proven | application, for example by fingerprint |
| `:optional` | yes | none, or one issued by a configured CA | TLS |
| `:required` | yes | only one issued by a configured CA | TLS |

`:request` needs a custom rustls `ClientCertVerifier`. It is safe Rust: it
accepts the certificate without parsing it, reads only the certificate's
SubjectPublicKeyInfo with a small DER reader, and has rustls check the TLS 1.3
signature against that key (`verify_tls13_signature_with_raw_key`). It does not
check expiry, version, extensions or anything else in the certificate. Naming
no CA matters, because clients may withhold a certificate that matches none of
the names. `:request` is what the OTP gateway's accept-anything `verify_fun`
with `certificate_authorities: false` does today.

Alternative rejected: rustls's `verify_tls13_signature`, which parses the whole
certificate with webpki first. Task 1.3 showed it refusing X.509 v1
certificates (as `openssl x509 -req` without extensions issued before
OpenSSL 3.2) and certificates with an unknown critical extension, which the
OTP gateway accepts. The public-key-only check accepted both.

Key types, as measured beside the OTP gateway configuration in task 1.3:

| Key | Server identity | Client certificate in `:request` |
| --- | --- | --- |
| ECDSA P-256, P-384 (SEC1 or PKCS#8) | yes | yes |
| RSA 2048 to 4096 bits, `rsaEncryption` (PKCS#1 or PKCS#8) | yes | yes |
| RSA over 4096 up to 8192 bits | no: `ring` signs with at most 4096 bits (task 3.1) | yes |
| Ed25519 | yes (the OTP gateway's loader refuses it) | yes |
| ECDSA P-521 | no: `Teals.config/1` fails; OTP accepts | sent as no certificate |
| Ed448, RSA-PSS (`rsassaPss` keys) | no (the OTP gateway's loader refuses them) | sent as no certificate |
| RSA under 2048 bits | no: `Teals.config/1` fails; OTP accepts | handshake fails |

"Sent as no certificate" means the client finds none of its keys in the
signature schemes the server lists and sends an empty certificate, so the
host sees an unauthenticated client. These limits are `ring`'s. Another
provider would add P-521 at the cost of a different native build.

One listener has one certificate. A gateway serving Incus and Docker clients
presents the same certificate to both, so it must satisfy both: Incus clients
pin its fingerprint, while the Docker CLI with TLS verification uses the
gateway's certificate as its CA and checks the address it dials against the
certificate's names. That changes nothing in `:teals`. Gate 1.1 showed the
Docker CLI accepting a self-signed `CA:FALSE` certificate like the gateway's
default as its CA for `127.0.0.1`.

### 8. Ranch transport

`Teals.Ranch` delegates listening to `:ranch_tcp`, after taking `:config` out of
`socket_opts`. The listen socket and accepted sockets are wrappers that carry the
handle to `handshake`. `close/1` also accepts the wrapper, which Ranch calls
after a failed handshake. Client-side callbacks return
`{:error, :not_supported}`.

`setopts` accepts `active`, `send_timeout`, `send_timeout_close`, `buffer` and
`half_close`. `buffer` caps the plaintext in one data message, up to 64 KiB.
`exit_on_close` is accepted and has no effect. `linger` is also ignored: Cowboy
sets `{true, 0}` during close, which would reset the connection and drop queued
data. Other options return `{:error, :einval}`.

Changing the TLS configuration of a running listener uses Ranch's suspend,
set options and resume; existing connections keep the old configuration.

### 9. Cowboy integration: identity and WebSockets

Hosts use plain `:cowboy_clear` with `Teals.Ranch`, plus one stream handler:

```elixir
stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
```

`handshake` runs in Cowboy's connection process and leaves the client
certificate and the socket there. The stream handler does two things:

- **Identity.** It copies the certificate into `req.cert`, so
  `:cowboy_req.cert/1` and `Plug.Conn.get_peer_data/1` work unchanged and
  gateway libraries need no certificate changes. Without the handler the
  certificate is absent, so a host that checks it refuses the client.
- **WebSockets.** When a stream switches protocol to `cowboy_websocket`, it
  sets `half_close: false` on the socket before Cowboy takes over. Any other
  `switch_protocol` target keeps half-close.

Why WebSockets end on the peer's `close_notify`:

- RFC 6455 closes with Close frames and has no half-close. A peer that sends
  `close_notify` will send no Close frame or pong.
- That is what happens on the OTP gateway today: `{:ssl_closed, _}` ends the
  WebSocket with `{:error, :closed}`, and the handler cleans up its relay.
- If `{:teals_read_closed, socket}` reached `websocket_info/2` instead, the
  Incus gateway's handler would drop it and, with `idle_timeout: :infinity`,
  hold the connection until its relay ended or a revocation killed it. Another
  handler, such as a Phoenix socket behind `WebSockAdapter`, might crash on it.

Alternative rejected: each WebSocket handler matches `{:teals_read_closed, _}`.
Every handler would need a `:teals`-specific change, and handlers behind
adapters cannot easily add one.

Only HTTP/1.1 is supported.

Alternative rejected for identity: a custom protocol module that calls
`cowboy_http:init/6` and passes the certificate in the proxy header argument.
It was tested too, but relies on an internal function, takes PROXY protocol's
slot and makes every consumer read a different field.

### 10. One gateway listener for Incus and Docker

The host runs one Ranch listener: `Teals.Ranch`, `:cowboy_clear`, the stream
handler, and one configuration with the gateway's certificate,
`verify: :request` and ALPN `http/1.1`. Its handler chain is the one the
gateway would have used on `:ssl`: the Incus handler takes its raw upgrades,
its fallback is a Docker handler that takes Docker's raw upgrades for a
Docker-scoped certificate, and that handler's fallback is Plug, which serves
ordinary Docker HTTP, the Incus REST relay and the host's other routes. `:teals`
does not route, and treats every request the same way.

Docker paths do not collide with Incus paths (`/1.0`, discovery at `/`), so one
listener is the plan. A second listener built the same way, on another port
with the same identity and trust, needs no change to `:teals`; it is the
fallback only if a real collision or Cowboy constraint appears.

Revocation stays the host's: it kills or closes the processes that own a
revoked certificate's streams. Because any process may call `close/1`, the host
can also close a taken-over socket from outside the relay that owns it.

### 11. What each consumer must change

These are separate changes in other repositories.

**Incus gateway library (`opsmaru_incus`).**

- The raw relay for SFTP and NBD matches only `:tcp` and `:ssl` tags on the
  client socket, so over `:teals` it would receive no client data. It must
  match the tags from `transport.messages()`, and treat
  `{:teals_read_closed, socket}` as client read EOF only: shut down the
  backend's write side and keep writing to the client. Today it marks both
  directions closed on `{:ssl_closed, _}`, because OTP cannot write after it.
- The same relay also cuts a half-closed tunnel after a fixed drain deadline.
  At the first end of stream in either direction, it sets a deadline of the
  smaller of the backend connection timeout (5 s by default) and the idle
  timeout. Traffic in the open direction does not extend it. A test of the
  current gateway saw it: with the guest's side ended first and the client
  writing every 500 ms, the tunnel closed after about 5 s and only 10 of 16
  writes arrived. For half-close to hold, the open direction must instead run
  under the relay's idle timeout and lifetime, as a fully open tunnel does. A
  drain bound may remain only for a direction that stays idle, and traffic
  must reset it.
- Its WebSocket handler, its certificate reads (`:cowboy_req.cert/1`,
  `Plug.Conn.get_peer_data/1`), its use of `:cowboy_req.peer/1` and its
  `switch_protocol` takeover need no change. The raw takeover's `setopts`
  (`active`, `exit_on_close`, `buffer`, `send_timeout`, `send_timeout_close`),
  `controlling_process`, `shutdown(:write)` from a writer process, and `close`
  from the Cowboy process are all supported.
- No other gateway module touches the client socket's transport. The
  `:ssl` tags elsewhere belong to backend sockets opened through Mint, which
  this change does not affect. With a Unix socket backend, half-close then
  holds end to end; with an HTTPS backend, the backend leg still has OTP's
  limitation.

**Docker relay library (`opsmaru_containers`).** `Transport.CowboyStream`
matches only `:ssl` and `:tcp` tags. It must match the tags from
`transport.messages()` and treat `{:teals_read_closed, socket}` as read EOF
without marking the peer closed, so writes continue.

Both changes keep working on `ranch_ssl` and `ranch_tcp`, so they can be
released before the host switches.

**Host.**

- Build the listener in decision 10 instead of `ranch_ssl` with `cowboy_tls`:
  replace the `verify_fun`, `cacerts`, `certificate_authorities` and
  `fail_if_no_peer_cert` options with `verify: :request`, and add the stream
  handler.
- Mount Docker's paths on the gateway, before the unknown-path fallback, in
  the handler chain of decision 10, instead of on a separate local socket.
- Grant Docker access by an enrolled client certificate with the `docker`
  scope, and close a revoked certificate's Docker streams within the same
  interval as its Incus streams.
- Refuse `:teals` for an identity key rustls cannot use, and warn about
  enrolled client keys it cannot verify (migration step 1).
- Count its revocation bound from the stream owner's exit, as on `:ssl`, and
  document that the TCP close follows within `close_timeout` (decision 6).
- Give Docker clients the gateway's certificate as their CA, with names that
  match the address they dial (decision 7).

### 12. License and release targets

The license is Apache-2.0, like the gateway libraries this serves. Every
locked crate is compatible: rustls (Apache-2.0, ISC or MIT), `ring`
(Apache-2.0 and ISC), Rustler (Apache-2.0 or MIT), and the small
dependencies under MIT, Apache-2.0, ISC, BSD-3-Clause or Unicode-3.0.
`cargo deny` keeps it that way (task 8.2).

The first release ships precompiled NIFs for:

- `aarch64-apple-darwin`, where the first gateway host runs;
- `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, which CI tests
  anyway.

Intel macOS and musl Linux are left out until a host needs them; there,
`:teals` builds from source with Rust.

The NIF is developed, tested and released with Rust 1.100.0, pinned in
`rust-toolchain.toml`, with the Rustler 0.39 crate, Elixir `rustler` 0.38 and
`rustler_precompiled` 0.10 (task 1.4). A source build needs Rust 1.91 or later
(Rustler 0.39's minimum), declared as the crate's `rust-version`. Release
builds are stripped. Rust 1.86 produced stripped libraries that macOS 27's
dyld refused ("mis-aligned LINKEDIT string pool"), while unstripped ones
loaded. With Rust 1.100 the stripped prototype NIF loads and builds a TLS
configuration. The prototype gates ran on 1.86; the NIF tests in section 3
rerun their cases on the pinned toolchain.

## Migration / Rollback

For an existing OTP `:ssl` gateway, ending with Docker on that gateway:

0. **Prove the blocker is gone.** Before anything else is built, the pinned
   Docker CLI runs attach and `exec -i` with redirected stdin over a prototype
   of this transport, through Cowboy's raw takeover, and receives all output
   written after its stdin EOF (task 1.1). If it does not, this change returns
   to planning and Docker stays off the gateway. Done: it passed against a
   scripted engine. A real engine and BuildKit remain for step 5.
1. **Before switching.** Task 1.3 ran every kind of identity and client
   certificate the gateway produces or accepts; the differences are in the
   key-type table of decision 7. The host must:
   - refuse to select `:teals` while its identity has a P-521 key or an RSA
     key outside 2048 to 4096 bits, with an error that names the key, since
     `Teals.config/1` would fail and stop the listener; the default identity
     is P-384 and works;
   - tell operators that clients whose only certificate has a P-521, Ed448,
     RSA-PSS or sub-2048-bit RSA key lose access after the switch (the `incus`
     CLI's own certificate is P-384, Docker's documented one RSA-4096);
   - run its own identity and a sample of enrolled certificates through
     `Teals.config/1` and a handshake in `:request` mode, as a final check.
2. **Release the consumer changes** in decision 11. They are
   transport-neutral, so the gateway still runs on `:ssl` with them.
3. **Switch by configuration.** The host chooses the listener implementation,
   `:ssl` or `:teals`, at start. The port, certificate and key files, trust
   store, ALPN and TLS version stay the same, so clients need no change. A
   restart drops open connections, as any restart does.
4. **Enable Docker routes only on `:teals`.** On `:ssl` they stay unmounted and
   return the gateway's unknown-path failure, because Docker cannot work there.
   No separate local Docker socket is needed.
5. **Accept** with the real CLIs: Incus REST, exec (interactive and not),
   console, events, file transfer over SFTP, NBD and migration WebSockets;
   Docker run, exec with and without stdin, attach, cp and buildx; the host's
   other Plug routes; revocation ending each kind of stream within the host's
   deadline.

**Rollback** is switching the setting back and restarting. No state changes
between the two: trust store, certificate files and configuration are the same.
Docker routes disappear from the gateway and Docker clients get the
unknown-path failure until the switch is made again. With no separate Docker
socket, rolling back means no Docker access at all; that is the cost of having
one gateway.

## Risks / Trade-offs

- **rustls with `ring` refuses some keys OTP accepts**: P-521 identities and
  RSA identities outside 2048 to 4096 bits, and P-521, Ed448, RSA-PSS and
  sub-2048-bit RSA client keys
  (task 1.3) → the host refuses such an identity before switching and warns
  about such clients (migration step 1). The `:request` check reads only the
  public key, so certificate shape (version, extensions, validity) does not
  matter, as on OTP.
- **The public-key reader is our own DER parsing** of untrusted input → small,
  safe Rust, fuzzed with the other inputs (task 3.5).
- **The full transport behaves differently from the gate's prototype** → the
  gate used a minimal transport; the Docker CLI cases in task 1.1 become
  regression tests for the real one, plus a real engine and BuildKit in
  acceptance.
- **One certificate for two kinds of client** → the Docker CLI uses the
  gateway's certificate as its CA and checks names, Incus pins the
  fingerprint. Gate 1.1 showed the Docker side for `127.0.0.1`. Several
  certificates by SNI are out of scope.
- **A host treats a `:request` certificate as authenticated** → it proves only
  that the client holds the key; say so in the docs. `:none` is the default.
- **Cowboy behaviour changes** → test half-close, identity and the WebSocket
  switch in CI against each supported Cowboy version (only 2.21.0 so far).
- **Without the stream handler, WebSockets keep half-close** and their handlers
  receive `{:teals_read_closed, socket}` → the docs make the handler required
  for WebSockets, and a test pins the failure.
- **A native fault stops the VM** → no unsafe code of our own, small NIF
  surface. Isolation in a separate OS process is not provided. On a unified
  gateway this takes Incus and Docker down together, as an `:ssl` crash of the
  listener would not.
- **rustls memory is invisible to BEAM accounting** → measure per connection;
  document Ranch `max_connections` as the limit.
- **Flushing on owner exit** delays the TCP close by up to `close_timeout`
  after a revocation kill → no new data is accepted after the kill, and the
  bound counts from the kill (decision 6). A host whose check and kill already
  fill its bound, such as a 4.5 s check plus a 0.5 s grace against 5 s, closes
  TCP up to `close_timeout` after the bound.
- **A peer that vanishes after `close_notify`** is noticed only when a write
  fails → owners need their own idle timeout.
- **A half-closed connection that Cowboy still owns** stays until Cowboy's
  request or idle timeout, and Cowboy logs a stray-message warning.
- **A rustls upgrade changes half-close** → the interoperability cases run in CI.

## Open Questions

None. Task 1.2 answered them: license and targets in decision 12, default
`close_timeout` in decisions 6 and 7.
