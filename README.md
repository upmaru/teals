# teals

TLS 1.3 server sockets for Elixir that keep TLS 1.3 half-close, with Ranch,
Cowboy and Bandit integrations, backed by [rustls](https://github.com/rustls/rustls) in a NIF.

## Table of contents

- [Why?](#why)
- [Installation](#installation)
- [Standalone ML-DSA-65 signatures](#standalone-ml-dsa-65-signatures)
- [Hybrid TLS configuration](#hybrid-tls-configuration)
  - [Plain TCP](#plain-tcp)
  - [Ranch](#ranch)
  - [Cowboy](#cowboy)
  - [Verify hybrid negotiation](#verify-hybrid-negotiation)
- [Bandit HTTPS](#bandit-https)
  - [Phoenix endpoint](#phoenix-endpoint)
- [Performance](#performance)
- [Development](#development)
- [License](#license)

## Why?

Teals grew out of building a TLS gateway for Docker. When stdin reaches EOF
during `docker exec -i` or `docker attach`, the client can send TLS 1.3
`close_notify` and keep reading the command's output. In our tests, OTP 27's
`:ssl` could close the entire connection on that alert in active mode, dropping
the rest of the reply. [OTP issue #12296](https://github.com/erlang/otp/issues/12296)

Teals delivers the remaining input, reports EOF, and keeps the server's write
side open so the command can finish sending output. Our regression tests run
the Docker CLI against a test Engine endpoint and check that it receives output
written after stdin closes. [Docker CLI tests](test/teals/docker_test.exs)

The earlier [X25519 loopback benchmarks](#performance) compared Teals with
OTP 27.3.

- **Lower handshake CPU.** The server used 49–65% less CPU per full handshake
  across the tested certificate types and platforms.
- **Higher concurrent upload throughput.** With 16 connections, aggregate
  upload throughput was 2.17× on macOS arm64 and 3.02× on Linux x86_64.
- **Lower idle memory on macOS.** Teals used 24.8 KiB per idle connection
  including native allocations, compared with 26.6 KiB for `:ssl`. The Linux
  figures cover BEAM memory only.

In the same runs, Linux downloads favored `:ssl`, and small echo throughput
was close on both platforms.

Teals also offers [hybrid post-quantum key exchange](#hybrid-tls-configuration)
on OTP 27 using the same PEM certificate and key. OTP added native support
for hybrid groups in 28.3. [OTP 28.3 release notes](https://www.erlang.org/patches/OTP-28.3)

## Installation

Add Teals `0.2.0` from Hex to your application's `mix.exs`. For Cowboy,
include the optional Cowboy dependency, which brings in Ranch.

```elixir
defp deps do
  [
    {:teals, "~> 0.2.0"},
    {:cowboy, "~> 2.12"}
  ]
end
```

For a custom Ranch protocol, use `{:ranch, "~> 2.2"}`. For a plain TCP
server, use just `teals`. See [Bandit HTTPS](#bandit-https) for the Bandit
dependencies. Then run `mix deps.get`. Teals requires Elixir 1.19 or later.

Hex packages use precompiled NIFs on `aarch64-apple-darwin`,
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (glibc 2.34 or
later). Teals downloads the NIF from GitHub Releases and verifies it
against the checksum in the Hex package. To build from source on other
targets or from a checkout, add `{:rustler, "~> 0.38", runtime: false}` and
run Mix with `TEALS_BUILD=1`. A source build needs Rust 1.91 or later and a
C compiler. Targets without pre-generated AWS-LC bindings also need
CMake and libclang.

The hybrid-enabled precompiled NIFs include AWS-LC. Their compressed
artifacts are about 1.37 MB for macOS arm64, 1.51 MB for Linux x86_64, and
1.37 MB for Linux arm64, an increase of about 0.6 MB per target.

## Standalone ML-DSA-65 signatures

`Teals.MLDSA65` signs and verifies binary messages on OTP 27 without a TLS
socket or listener. It uses pure [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)
ML-DSA-65 with an empty context. The caller supplies any domain separator,
canonical serialization and transport encoding. TLS certificates and key
exchange are independent of this API.

This API is **unreleased**. The 0.2.0 artifacts lack these entry points.
Build this revision from source as described under [Installation](#installation)
or use a matching precompiled NIF once released. AWS-LC is bundled in the NIF.
No system OpenSSL or OTP ML-DSA support is needed.

```elixir
alias Teals.MLDSA65

{:ok, key, private_der} = MLDSA65.generate_key()
{:ok, public} = MLDSA65.public_key(key)

# Save private_der securely. Reload it once when starting the signer.
{:ok, signer} = MLDSA65.load_key(private_der)
payload = ~s({"request":1})
message = <<"assertion/1", 0, payload::binary>>
{:ok, signature} = MLDSA65.sign(signer, message)

# A verifier needs only the trusted public key and the exact message bytes.
:ok = MLDSA65.verify(public, message, signature)
```

The private key is an **unencrypted** 54-byte PKCS#8 v1 DER document in
[RFC 9881 seed form](https://www.rfc-editor.org/rfc/rfc9881#section-6).
Keep it in authenticated secret storage and never log it. Use the opaque
handle for repeated signing. Public keys are 1,952 raw bytes and detached
signatures are 3,309 raw bytes. Signatures can vary for the same input.
Accept only `:ok` from verification. See `Teals.MLDSA65` for error tuples,
including `{:error, :unavailable}` when native support is missing.

## Hybrid TLS configuration

Hybrid post-quantum key exchange is available with every configuration.
`X25519MLKEM768` combines X25519 and ML-KEM-768 for session key exchange.
Teals selects the first group in the client's preference list that it
supports. Clients that offer only X25519, P-256 or P-384 can still connect.
The group list is fixed, and server authentication uses the usual PEM
certificate and private key. [Hybrid TLS standard](https://www.rfc-editor.org/rfc/rfc10024.html)

For local testing, use OpenSSL 3.5 or later to generate a short-lived
certificate for `localhost`.

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
  -keyout server-key.pem -out server.pem
```

Build the configuration once at startup and pass it to the listener:

```elixir
{:ok, config} =
  Teals.config(certfile: "server.pem", keyfile: "server-key.pem")
```

For mutual TLS, use a configuration that requires a certificate issued
by a trusted client CA:

```elixir
{:ok, config} =
  Teals.config(
    certfile: "server.pem",
    keyfile: "server-key.pem",
    verify: :required,
    cacertfile: "client-ca.pem"
  )
```

Use `verify: :optional` to allow clients to connect without a certificate
while still verifying any they present.

### Plain TCP

Run the configuration above, then accept one TCP connection and upgrade it
to TLS in the process that owns the accepted socket:

```elixir
{:ok, listener} =
  :gen_tcp.listen(8443, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])
{:ok, tcp} = :gen_tcp.accept(listener)
{:ok, socket} = Teals.handshake(tcp, config, 5_000)
:ok = Teals.send(socket, "hello\n")
:ok = Teals.close(socket)
:ok = :gen_tcp.close(listener)
```

### Ranch

Use `Teals.Ranch` as the transport and put `config` in `socket_opts`.
Your protocol calls `:ranch.handshake/1` from its connection process and
uses the transport callbacks on the returned socket:

```elixir
defmodule GreetingProtocol do
  @behaviour :ranch_protocol

  @impl true
  def start_link(ref, transport, _opts) do
    {:ok, :proc_lib.spawn_link(fn -> greet(ref, transport) end)}
  end

  defp greet(ref, transport) do
    {:ok, socket} = :ranch.handshake(ref)
    :ok = transport.send(socket, "hello\n")
    transport.close(socket)
  end
end

{:ok, _pid} =
  :ranch.start_listener(
    :greeting,
    Teals.Ranch,
    %{socket_opts: [ip: {127, 0, 0, 1}, port: 8443, config: config]},
    GreetingProtocol,
    %{}
  )
```

Stop the example with `:ranch.stop_listener(:greeting)`. To put a
listener in your application's supervision tree, use
`:ranch.child_spec/5` with the same arguments.

### Cowboy

Start this listener on port 8443 after stopping any other example. Use
`:cowboy_clear` as the Ranch protocol. `Teals.Ranch` terminates TLS and
Cowboy serves HTTP/1.1.

```elixir
defmodule HelloHandler do
  def init(req, state) do
    req = :cowboy_req.reply(200, %{"content-type" => "text/plain"}, "hello\n", req)
    {:ok, req, state}
  end
end

{:ok, config} =
  Teals.config(certfile: "server.pem", keyfile: "server-key.pem", alpn: ["http/1.1"])

dispatch = :cowboy_router.compile([{:_, [{"/", HelloHandler, []}]}])

{:ok, _pid} =
  :ranch.start_listener(
    :https,
    Teals.Ranch,
    %{socket_opts: [ip: {127, 0, 0, 1}, port: 8443, config: config]},
    :cowboy_clear,
    %{
      env: %{dispatch: dispatch},
      stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
    }
  )
```

Put `Teals.Cowboy.StreamHandler` first. It makes the accepted client
certificate available to `:cowboy_req.cert/1` and
`Plug.Conn.get_peer_data/1` and gives WebSocket upgrades full-close
behavior. Ordinary TLS sockets keep half-close.

For mutual TLS on Cowboy, include the client CA options in the same
`Teals.config/1` call as `alpn: ["http/1.1"]`.

To serve a Plug app through the same listener, add
`{:plug_cowboy, "~> 2.7"}` to your dependencies and initialize the Plug's
options when building the Cowboy route. Keep the Ranch transport and
stream handler in the listener options.

```elixir
dispatch = :cowboy_router.compile([
  {:_, [{"/", Plug.Cowboy.Handler, {MyPlug, MyPlug.init([])}}]}
])
```

### Verify hybrid negotiation

With a listener running, connect from a second terminal using the same
version of OpenSSL. [OpenSSL supported groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)

```sh
openssl s_client -connect 127.0.0.1:8443 -servername localhost \
  -verify_hostname localhost -verify_return_error -CAfile server.pem \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

The output should show TLS 1.3, successful certificate verification, and
`X25519MLKEM768` as the negotiated group. Restart the one-shot TCP example
before connecting again. To check classical compatibility, repeat with
`-groups X25519`. To check the Cowboy route, run
`curl --http1.1 --cacert server.pem https://localhost:8443/`.

For a listener that requires mutual TLS, use a client certificate issued by
the CA configured in `cacertfile` and its matching private key. Supply both
files to OpenSSL and to curl when checking the Cowboy route.

```sh
openssl s_client -connect 127.0.0.1:8443 -servername localhost \
  -verify_hostname localhost -verify_return_error -CAfile server.pem \
  -cert client.pem -key client-key.pem \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null

curl --http1.1 --cacert server.pem --cert client.pem --key client-key.pem \
  https://localhost:8443/
```

## Bandit HTTPS

Add Bandit alongside Teals in your application's dependencies.
The integration tests use Bandit 1.15.0 and Thousand Island 1.6.0.
Bandit brings in Thousand Island as a dependency.

```elixir
def deps do
  [
    {:teals, "~> 0.2.0"},
    {:bandit, "~> 1.15.0"}
  ]
end
```

Add the HTTPS listener to your application supervisor. Use absolute PEM
paths or paths relative to Bandit's `:otp_app`. Use your existing Plug in
place of `MyApp.Router`.

```elixir
children = [
  {Bandit,
   plug: MyApp.Router,
   scheme: :https,
   port: 8443,
   certfile: Path.expand("server.pem"),
   keyfile: Path.expand("server-key.pem"),
   thousand_island_options: [transport_module: Teals.ThousandIsland]}
]

Supervisor.start_link(children, strategy: :one_for_one)
```

Bandit's HTTP settings determine the advertised ALPN values. HTTP/1.1 still
works without ALPN when enabled. Both HTTP versions are enabled by default.

To require a trusted client certificate, use these `thousand_island_options`
in the child specification. The Plug can read the leaf certificate in DER
as `Plug.Conn.get_peer_data(conn).ssl_cert`. With `verify: :optional`, a client
may connect anonymously and the field is `nil`.

```elixir
thousand_island_options: [
  transport_module: Teals.ThousandIsland,
  transport_options: [
    teals: [verify: :required, cacertfile: Path.expand("client-ca.pem")]
  ]
]
```

Use OpenSSL 3.5 or later to check which group the listener negotiates.
Use the CA that issued the server certificate in `-CAfile`.

```sh
printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
  openssl s_client -connect localhost:8443 -servername localhost \
    -verify_hostname localhost -verify_return_error -CAfile server-ca.pem \
    -tls1_3 -groups X25519MLKEM768 -brief -ign_eof
```

The output reports `X25519MLKEM768` as the negotiated TLS 1.3 group.
Use `-groups X25519` to verify classical fallback, which OpenSSL can show
as `Peer Temp Key: X25519`. For the mTLS listener,
add `-cert client.pem -key client-key.pem`.

When the peer sends TLS `close_notify`, the Bandit connection finishes after
already queued writes drain and Teals sends its own `close_notify`. A TLS
error or truncated TCP stream also ends the HTTP or WebSocket handler.

### Phoenix endpoint

If your Phoenix endpoint already uses `Bandit.PhoenixAdapter`, add
`transport_module: Teals.ThousandIsland` to its existing
`https[:thousand_island_options]`. Keep the endpoint in your application
supervisor and preserve its other endpoint settings. If your endpoint uses
Cowboy, add Bandit and select `Bandit.PhoenixAdapter`. Translate any
Cowboy-specific listener options to Bandit options. Remove OTP TLS options
such as `cipher_suite` and `versions` from the converted listener, which
uses Teals' TLS 1.3 policy.

For example, add this to the production section of `config/runtime.exs`.
Set `TLS_CERTFILE` and `TLS_KEYFILE` to absolute PEM paths in the running
application.

```elixir
config :my_app, MyAppWeb.Endpoint,
  adapter: Bandit.PhoenixAdapter,
  server: true,
  https: [
    port: 8443,
    certfile: System.fetch_env!("TLS_CERTFILE"),
    keyfile: System.fetch_env!("TLS_KEYFILE"),
    thousand_island_options: [transport_module: Teals.ThousandIsland]
  ]
```

Start the endpoint as usual. Use the OpenSSL command in
[Bandit HTTPS](#bandit-https) to confirm that the Phoenix endpoint negotiates
`X25519MLKEM768`. For mTLS, put the same `transport_options: [teals: ...]`
from the Bandit example inside the endpoint's `thousand_island_options`.
[Phoenix endpoint configuration](https://hexdocs.pm/phoenix/Phoenix.Endpoint.html#module-adapter-configuration)

## Performance

Compared with OTP's `:ssl` as a TLS 1.3 server, by
[`bench/run.exs`](https://github.com/upmaru/teals/blob/main/bench/run.exs)
(`mise run bench`). Both servers run in one VM behind the same accept loop and
protocol, so only the TLS calls differ; a Go `crypto/tls` client drives both
over loopback from its own process. The client offers only X25519 to both
servers. Each figure, memory included, is the median of 5 rounds with OTP
27.3 and 16 schedulers. Both servers negotiated TLS_AES_128_GCM_SHA256, and
every handshake was a full one. The Teals build in these runs used the
`ring` provider for rustls. Transfer and echo figures leave out opening
their connections.

Linux x86_64: an Ubuntu 24.04 container limited to 16 threads of an Intel Xeon
E5-2697 v4; OTP's crypto uses Ubuntu's OpenSSL 3.0.13.

| Scenario | teals | `:ssl` | teals / `:ssl` |
| --- | ---: | ---: | ---: |
| Handshakes, ECDSA P-256, 64 at a time | 6,020 /s | 3,760 /s | 1.60 |
| Handshakes, RSA 2048, 64 at a time | 4,400 /s | 2,650 /s | 1.66 |
| Download, 1 connection | 564 MiB/s | 651 MiB/s | 0.87 |
| Download, 16 connections | 3,456 MiB/s | 4,078 MiB/s | 0.85 |
| Upload, 1 connection | 207 MiB/s | 160 MiB/s | 1.29 |
| Upload, 16 connections | 1,611 MiB/s | 533 MiB/s | 3.02 |
| Echo 64 B, 1 connection | 12,300 round trips/s | 13,200 round trips/s | 0.93 |
| Echo 64 B, 64 connections | 155,300 round trips/s | 153,100 round trips/s | 1.01 |
| Memory per idle connection, BEAM only | 13.9 KiB | 26.3 KiB | — |

macOS arm64: an Apple M4 Max (16 cores); OTP's crypto uses OpenSSL 3.5.7.

| Scenario | teals | `:ssl` | teals / `:ssl` |
| --- | ---: | ---: | ---: |
| Handshakes, ECDSA P-256, 64 at a time | 11,970 /s | 12,060 /s | 0.99 |
| Handshakes, RSA 2048, 64 at a time | 11,590 /s | 9,560 /s | 1.21 |
| Download, 1 connection | 2,877 MiB/s | 2,020 MiB/s | 1.42 |
| Download, 16 connections | 4,818 MiB/s | 4,238 MiB/s | 1.14 |
| Upload, 1 connection | 631 MiB/s | 516 MiB/s | 1.22 |
| Upload, 16 connections | 1,662 MiB/s | 764 MiB/s | 2.17 |
| Echo 64 B, 1 connection | 28,900 round trips/s | 31,500 round trips/s | 0.92 |
| Echo 64 B, 64 connections | 86,100 round trips/s | 94,200 round trips/s | 0.91 |
| Memory per idle connection, BEAM and malloc | 24.8 KiB | 26.6 KiB | 0.93 |

- On macOS both servers made about 12,000 handshakes a second, the client's
  limit; the CPU table below shows the difference there.
- Uploads are faster with teals on both, most with many connections.
  Downloads are faster with teals on macOS and slower on Linux. Download on
  one connection on Linux varied: two of three runs gave 0.87 to 0.88, one
  1.65.
- Small request and response messages are within about 10% either way.
- teals keeps about 14 KiB per idle connection in the BEAM and 10 KiB in
  rustls's malloc (measured on macOS only); `:ssl` keeps its state in the
  BEAM.

The VM's CPU time per operation, teals / `:ssl` (below 1 is less CPU for
teals). It counts every thread of the VM, so it includes rustls in teals's NIF
and OpenSSL in OTP's crypto NIF, and not the client; scheduler busy-waiting
was off.

| Scenario | Linux x86_64 | macOS arm64 |
| --- | ---: | ---: |
| Handshake, ECDSA P-256 | 0.35 | 0.40 |
| Handshake, RSA 2048 | 0.43 | 0.51 |
| Download, 1 connection | 1.21 | 1.11 |
| Download, 16 connections | 0.92 | 1.11 |
| Upload, 1 connection | 0.93 | 1.16 |
| Upload, 16 connections | 0.67 | 0.83 |
| Echo 64 B, 1 connection | 0.93 | 1.02 |
| Echo 64 B, 64 connections | 0.92 | 1.24 |

teals takes a third to a half of `:ssl`'s CPU per handshake, although rustls
sends two session tickets per handshake and `:ssl` sends none, and less for
uploads on many connections; otherwise the two are within about a quarter of
each other, either way.

These are loopback figures; run `mise run bench` on your own hardware.

## Development

Tools are pinned with [mise](https://mise.jdx.dev) (Erlang, Elixir, Go for the
clients of the interoperability tests and the benchmark, Node for OpenSpec)
and `rust-toolchain.toml` (Rust, through rustup).

```bash
mise trust && mise install
mise run setup
mise run check
```

Developing this library builds the NIF from source. Building fetches the
locked Rust crates from crates.io unless they are already in your Cargo cache.
The tests also build a Go TLS client from `test/go_client`, which uses only
Go's standard library; `mix test --exclude go` skips its cases. Tests that
drive the `incus` or Docker CLI, each with scratch configuration in a temporary
directory, run only when that CLI is on the `PATH`.

`mise run bench` runs the comparison with `:ssl` above, sized by
`BENCH_ROUNDS` (default 5), `BENCH_HANDSHAKES` (5,000), `BENCH_TRANSFER_MIB`
(256), `BENCH_PINGPONG_SECONDS` (5) and `BENCH_IDLE_CONNECTIONS` (2,000).

The load tests are excluded from `mise run check`; `mise run load` runs them
alone. They hold `TEALS_LOAD_CONNECTIONS` connections (default 1000) to
measure memory per connection, make that many handshakes with each server key
type, and run mixed exchanges for `TEALS_LOAD_SECONDS` (default 30). The Go
client opens as many sockets as the server, so the file descriptor limit
(`ulimit -n`) must allow both.

## License

Apache-2.0. See [LICENSE](https://github.com/upmaru/teals/blob/main/LICENSE) and [NOTICE](https://github.com/upmaru/teals/blob/main/NOTICE).
