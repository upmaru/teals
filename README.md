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

Only TLS 1.3 is offered. The design, requirements and tasks are in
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
it builds from source, which needs Rust 1.91 or later and the optional
`{:rustler, "~> 0.38"}` dependency.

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
over loopback from its own process. Each figure is the median of 5 rounds with
OTP 27.3 and 16 schedulers. Both servers negotiated TLS_AES_128_GCM_SHA256
with X25519, and every handshake was a full one.

Linux x86_64: an Ubuntu 24.04 container limited to 16 threads of an Intel Xeon
E5-2697 v4, on a host running other workloads; OTP's crypto uses Ubuntu's
OpenSSL 3.0.13.

| Scenario | teals | `:ssl` | teals / `:ssl` |
| --- | ---: | ---: | ---: |
| Handshakes, ECDSA P-256, 64 at a time | 6,070 /s | 3,760 /s | 1.61 |
| Handshakes, RSA 2048, 64 at a time | 4,360 /s | 2,660 /s | 1.64 |
| VM CPU per handshake, ECDSA P-256 | 611 µs | 1,754 µs | 0.35 |
| VM CPU per handshake, RSA 2048 | 1,404 µs | 3,297 µs | 0.43 |
| Download, 1 connection | 567 MiB/s | 642 MiB/s | 0.88 to 1.65 |
| Download, 16 connections | 2,925 MiB/s | 4,015 MiB/s | 0.73 |
| Upload, 1 connection | 198 MiB/s | 151 MiB/s | 1.31 |
| Upload, 16 connections | 1,711 MiB/s | 502 MiB/s | 3.41 |
| Echo 64 B, 1 connection | 12,300 round trips/s | 12,500 round trips/s | 0.98 |
| Echo 64 B, 64 connections | 151,100 round trips/s | 152,300 round trips/s | 0.99 |

macOS arm64: an Apple M4 Max (16 cores); OTP's crypto uses OpenSSL 3.5.7.

| Scenario | teals | `:ssl` | teals / `:ssl` |
| --- | ---: | ---: | ---: |
| VM CPU per handshake, ECDSA P-256 | 196 µs | 482 µs | 0.41 |
| VM CPU per handshake, RSA 2048 | 585 µs | 1,148 µs | 0.51 |
| Download, 1 connection | 3,042 MiB/s | 2,192 MiB/s | 1.39 |
| Download, 16 connections | 4,620 MiB/s | 4,420 MiB/s | 1.05 |
| Upload, 1 connection | 609 MiB/s | 513 MiB/s | 1.19 |
| Upload, 16 connections | 1,623 MiB/s | 757 MiB/s | 2.14 |
| Echo 64 B, 1 connection | 27,800 round trips/s | 30,400 round trips/s | 0.92 |
| Echo 64 B, 64 connections | 85,400 round trips/s | 91,400 round trips/s | 0.93 |
| Memory per idle connection | 25 KiB | 28 KiB | 0.88 |

- teals spends about half the CPU or less per handshake, although rustls
  sends two session tickets per handshake and `:ssl` sends none. On macOS
  both servers made 11,000 to 12,000 handshakes a second, the client's limit,
  so that table shows only the CPU time.
- Uploads are faster with teals on both, most with many connections.
  Downloads on many connections were slower on Linux. Download on one
  connection varied between runs on the shared Linux host, so its range of
  two runs is shown.
- Small request and response messages are about as fast on Linux and about
  7% slower on macOS, where teals passing each one through its connection
  process shows more.
- teals's memory per idle connection is 14 KiB in the BEAM (on both) and
  10 KiB in rustls (measured on macOS), against 28 KiB in the BEAM for
  `:ssl`.

The VM's CPU time per operation, teals / `:ssl` (below 1 is less CPU for
teals). It counts every thread of the VM, so it includes rustls in teals's NIF
and OpenSSL in OTP's crypto NIF, and not the client; scheduler busy-waiting
was off.

| Scenario | Linux x86_64 | macOS arm64 |
| --- | ---: | ---: |
| Handshake, ECDSA P-256 | 0.35 | 0.41 |
| Handshake, RSA 2048 | 0.43 | 0.51 |
| Upload, 16 connections | 0.63 | 0.81 |
| Upload, 1 connection | 0.92 | 1.20 |
| Download, 1 connection | 1.15 | 1.07 |
| Download, 16 connections | 0.90 | 1.02 |
| Echo 64 B, 1 connection | 0.87 | 1.00 |
| Echo 64 B, 64 connections | 0.94 | 1.24 |

teals takes a third to a half of `:ssl`'s CPU per handshake and less for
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
