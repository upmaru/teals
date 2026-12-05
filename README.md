# teals

TLS 1.3 server sockets for Elixir that keep TLS 1.3 half-close, for Ranch and
Cowboy, backed by [rustls](https://github.com/rustls/rustls) in a NIF.

In TLS 1.3 a peer's `close_notify` ends only its own direction. OTP `:ssl`
closes both directions when it receives one
([erlang/otp#12296](https://github.com/erlang/otp/issues/12296)), so a server
cannot reply after a client has finished sending. That breaks protocols that
rely on half-close, such as the Docker CLI's attached streams and file
transfer tunnels. teals keeps the write side open, and fits under Cowboy as a
Ranch transport.

TLS 1.3 key exchange follows the client's preference among
`X25519MLKEM768`, X25519, P-256 and P-384. The hybrid group combines X25519
with ML-KEM-768. Certificate authentication uses the existing key types.

The design, requirements and tasks are in
[`openspec/changes/add-half-close-tls-server`](https://github.com/upmaru/teals/tree/main/openspec/changes/add-half-close-tls-server).

## Installation

```elixir
def deps do
  [
    {:teals, "~> 0.1"},
    # For Teals.Ranch and Teals.Cowboy.StreamHandler:
    {:cowboy, "~> 2.12"}
  ]
end
```

The NIF comes precompiled for `aarch64-apple-darwin`,
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (glibc 2.34 or
later), downloaded from this repository's GitHub release and checked against
the checksums in the Hex package. On other targets, or with `TEALS_BUILD=1`,
it builds from source, which needs Rust 1.91 or later, a C compiler, and the
optional `{:rustler, "~> 0.38"}` dependency. Targets without pre-generated
AWS-LC bindings also need CMake and libclang.

The precompiled NIFs include AWS-LC. The compressed artifacts are about
1.37 MB for macOS arm64, 1.51 MB for Linux x86_64, and 1.37 MB for Linux
arm64, an increase of about 0.6 MB per target over the `ring` builds.

## Usage

```elixir
{:ok, config} = Teals.config(certfile: "server.pem", keyfile: "key.pem")

:ranch.start_listener(:api, Teals.Ranch,
  %{socket_opts: [port: 8443, config: config]},
  :cowboy_clear, %{
    env: %{dispatch: dispatch},
    stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
  })
```

`Teals` documents the socket API, half-close and active mode; `Teals.Ranch`
and `Teals.Cowboy.StreamHandler` document the listener side.

## Performance

Compared with OTP's `:ssl` as a TLS 1.3 server, by
[`bench/run.exs`](https://github.com/upmaru/teals/blob/main/bench/run.exs)
(`mise run bench`). Both servers run in one VM behind the same accept loop and
protocol, so only the TLS calls differ; a Go `crypto/tls` client drives both
over loopback from its own process. Each figure, memory included, is the
median of 5 rounds with OTP 27.3 and 16 schedulers. Both servers negotiated
TLS_AES_128_GCM_SHA256 with X25519, and every handshake was a full one.
Transfer and echo figures leave out opening their connections.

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
