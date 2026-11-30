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

**Status:** planning and project skeleton. Nothing is usable yet. The design,
requirements and tasks are in
[`openspec/changes/add-half-close-tls-server`](openspec/changes/add-half-close-tls-server).

## Development

Tools are pinned with [mise](https://mise.jdx.dev) (Erlang, Elixir, Go for the
interoperability tests' client, Node for OpenSpec) and `rust-toolchain.toml`
(Rust, through rustup).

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

The load tests are excluded from `mise run check`; `mise run load` runs them
alone. They hold `TEALS_LOAD_CONNECTIONS` connections (default 1000) to
measure memory per connection, make that many handshakes with each server key
type, and run mixed exchanges for `TEALS_LOAD_SECONDS` (default 30). The Go
client opens as many sockets as the server, so the file descriptor limit
(`ulimit -n`) must allow both.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
