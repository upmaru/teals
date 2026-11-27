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

Tools are pinned with [mise](https://mise.jdx.dev) (Erlang, Elixir, Node for
OpenSpec) and `rust-toolchain.toml` (Rust, through rustup).

```bash
mise trust && mise install
mise run setup
mise run check
```

Developing this library builds the NIF from source. Building fetches the
locked Rust crates from crates.io unless they are already in your Cargo cache.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
