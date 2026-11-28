## 1. Gates before building

Task 1.1 runs first: if it fails, the change returns to planning.

- [x] 1.1 Docker CLI hijack over rustls, end to end (passed 8/8 in 3 runs against a scripted engine; the CLI accepted the server's own certificate as CA for 127.0.0.1 and offered no ALPN): with the existing NIF prototype and a minimal Ranch transport under `:cowboy_clear`, take over a Docker raw upgrade and relay it to a scripted or disposable engine. The pinned Docker CLI must receive all output written after its stdin EOF for `exec -i` with redirected stdin, `exec` and `run` without stdin, and attach. Also check that the CLI accepts the server's own certificate as its CA for the address it dials, and record its ALPN offer.
- [x] 1.2 Answer the open questions in design.md (license, targets, default `close_timeout`): Apache-2.0; precompiled for `aarch64-apple-darwin` and x86_64/aarch64 Linux gnu; `close_timeout` 1,000 ms, with revocation bounds counted from the owner's exit
- [x] 1.3 Verify the gateway's real server identities (default and operator) and enrolled client certificates with rustls/webpki in `:request` mode (generated identities and client certificates of every kind, beside an OTP control: the default and common operator identities work; P-521 and RSA-1024 identities fail; webpki's full parse refused X.509 v1 and unknown critical extensions, so `:request` now checks the public key only; see decision 7)
- [x] 1.4 Pin a current Rust toolchain and Rustler; check whether `strip` still breaks loading on macOS (Rust 1.100.0, Rustler crate 0.39 with Elixir `rustler` 0.38 and `rustler_precompiled` 0.10; stripped NIFs from 1.86 fail on macOS 27 dyld, from 1.100 they load, so release builds are stripped)
- [x] 1.5 Check ALPN `http/1.1` against the `incus` CLI with the any-certificate verifier (Incus 7.5.1 offers no ALPN, presents its certificate, and adds and queries a remote, the same as on OTP)

## 2. Project

- [x] 2.1 Create the Mix project, Rust crate, `mise.toml`, README, AGENTS.md, LICENSE and CI
- [x] 2.2 Define the canonical check (format, compile with warnings as errors, Credo, `cargo fmt`/`clippy`, tests, OpenSpec validation)

## 3. NIF

- [x] 3.1 Configuration handle with certificate, key, the four client verification modes and ALPN; `:request` checks proof of possession against the SubjectPublicKeyInfo only; unsupported keys fail with an error naming them
- [x] 3.2 `feed`, `encrypt`, `close_write`, peer certificate and negotiated protocol, without unsafe code (handshake input on a dirty scheduler, `feed` refused until the handshake ends, 64 KiB per call; Rust tests against a rustls client and Elixir tests against an OTP `:ssl` client, whose `shutdown(:write)` sent a TCP FIN without `close_notify`)
- [x] 3.3 Regression tests: input after `close_notify` does not spin, no write after our `close_notify`, buffers drained (Rust tests check rustls holds no ciphertext or plaintext after every call; they found a fatal alert and post-handshake messages written after our `close_notify`, now discarded, and a rustls 0.23.46 debug assertion a peer reaches with a bad record after it, so debug builds run rustls without debug assertions; Elixir tests repeat the cases against OTP's client, including a key update it requests after our `close_notify`)
- [x] 3.4 `panic = "unwind"` in every profile, checked by the canonical check; a test-only forced panic surfaces as an exception while another connection keeps working (a `compile_error!` in the NIF crate, beside Rustler 0.39's own, fails dev, release and `RUSTFLAGS` builds that would abort, and the check builds both profiles; the `test-panic` feature, enabled only by this repository's config, adds a NIF that panics under the connection's lock: it raises `:nif_panicked`, that connection's later calls raise `:poisoned`, and another connection keeps moving data both ways; a default release build has no such NIF)
- [x] 3.5 `cargo-fuzz` targets for handshake and record input, including after `close_notify`, and for the public-key reader: bounded run in CI, longer run before release (targets `handshake` (raw client flights), `session` (a real rustls client with data, key updates, both sides' `close_notify`, server writes, garbage and replayed records, each delivery corrupted, truncated or split; the server's plaintext must stay a prefix of what the client wrote) and `der`; `fuzz/run.sh` runs each for 60 s in CI on nightly-2026-11-28, and the workflow's manual dispatch takes `fuzz_seconds` for the release run; the first runs only reached the rustls debug assertion of task 3.3, so fuzz builds keep assertions and overflow checks for our crates only; then 60 s each found nothing locally: 3.5 M, 0.9 M and 0.27 M runs)
- [x] 3.6 NIF tests under AddressSanitizer in CI (`native/teals_nif/asan.sh`, also `mise run asan`, builds with nightly-2026-11-28 and `-Zsanitizer=address`, with ring's C code compiled by clang with `-fsanitize=address`; it runs the `teals_core` tests, then the Elixir suite in `MIX_ENV=asan`, which loads the ASan NIF from `priv/asan` into a BEAM given the ASan runtime (Linux: clang 18's, macOS: the toolchain's); a CI job runs it on Ubuntu and macOS; the NIF crate's own globals stay uninstrumented, as Apple's linker rejects Rustler's registration table once ASan pads it; locally on macOS both suites pass, ring's C objects carry ASan checks, and a heap overflow injected into the test-only panic NIF failed the run with a report; the Linux job has not run yet)

## 4. Core library

- [x] 4.1 Connection and writer processes, handshake with timeout, passive `recv` (`Teals.handshake/3` hands the accepted socket to a connection process, which makes every NIF call, with a linked writer doing the blocking sends; it reads TCP only during the handshake and while a `recv` waits, sets `exit_on_close: false`, and on failure flushes the alert within `close_timeout` and closes; `recv/3` follows `:gen_tcp` lengths and timeouts for the owner only, returns a short remainder before the end of reading, then `:read_closed` or `:truncated`; `peercert/1`, `negotiated_protocol/1`, `peername/1` and `sockname/1`; tests against OTP's client cover ALPN and the client certificate, TLS 1.2, a missing required certificate, a non-TLS client's alert, a silent client's timeout, a caller that does not own the socket, lengths, 4 MiB in order, no TCP read without a `recv` (failed when the connection read on), timeouts, read EOF, truncation, the owner's exit and a TLS failure after the handshake, also under ASan; owner exit still closes at once, flushing comes with 4.4)
- [x] 4.2 Chunked, ordered, bounded `send` with `send_timeout` and several callers, including callers that do not own the socket (`Teals.send/2` from any process: sends are served in arrival order, each encrypted in 64 KiB chunks while the writer holds under 512 KiB, and answered when the last chunk is queued; `send_timeout` counts from a send's last progress, and `send_timeout_close` closes at once; `setopts/2` takes those two and refuses others with `:einval`; a close that abandons queued ciphertext uses zero linger, as `:gen_tcp.close` otherwise waits up to about 10 s for a peer that does not read; tests: 32 MiB each way with a peer that reads only after writing, a peer that stops reading (queue under the mark plus one chunk), four concurrent senders without interleaving, both timeout options, and a non-owner sender answered `:closed` when the owner exits; round-robin chunking and a 64 MiB mark each failed them; also under ASan)
- [x] 4.3 Half-close, truncation, `shutdown` and `close` bounded by `close_timeout` (`shutdown(:write)` queues `close_notify` behind every earlier send, answers once it is queued, and has the writer shut down the TCP write side after it; later sends return `:write_closed`, and once the peer's `close_notify` arrives too `recv` reports `:closed`; `shutdown(:read)` stops reading without shutting down TCP's read side, which on macOS reset the connection when the peer then sent; `close/1` from any process answers waiting calls with `:closed`, sends what is queued and `close_notify`, waits for the writer and the port until `close_timeout`, then closes, resetting if anything is left; truncation is reported since 4.1; tests against OTP's client: no `close_notify` in reply to the peer's, writing after the peer's `close_notify` and FIN, `close_notify` after a waiting 4 MiB send while 4 MiB arrive, TCP EOF after `close_notify`, both directions ended, `shutdown(:read)`, `close` delivering 2 MiB then `close_notify`, `close` within a 300 ms `close_timeout` against a stalled peer, and `close` answering a waiting `recv`; an immediate `close_notify` and a close without a deadline each failed them; also under ASan. OTP's client cannot read after its own `close_notify`, so a reply read by a half-closed client is left to the Go cases of 5.1)
- [ ] 4.4 Active modes, read EOF delivered once per arm, `controlling_process`, owner exit flushing, and connection failure
- [ ] 4.5 `half_close: false`, including when set after read EOF

## 5. Interoperability tests

- [ ] 5.1 Go client cases: reply after EOF, data before EOF, two-way load, reverse order, truncation, later peer close
- [ ] 5.2 Client certificate cases for every mode, including `incus` and Docker CLIs and expired certificates
- [ ] 5.3 KeyUpdate before and after half-close; corrupted and trailing records
- [ ] 5.4 Many connections: memory per connection, handshake load, long run

## 6. Ranch and Cowboy

- [ ] 6.1 `Teals.Ranch` for TCP and Unix listeners, with the optional dependency checked absent and present, and the `buffer` and ignored options
- [ ] 6.2 `Teals.Cowboy.StreamHandler`, with the certificate checked through Cowboy and Plug over TLS
- [ ] 6.3 Raw takeover with EOF before and after it, to another process and in the same process; zero linger keeps the full response; the Docker CLI cases of task 1.1 as regression tests
- [ ] 6.4 `cowboy_websocket` through Plug: frames, pause and resume, `close_notify` before and after takeover, server Close frame delivered on exit, and the documented result without the stream handler
- [ ] 6.5 One listener with HTTP, WebSocket and raw takeover traffic at once

## 7. Consumer acceptance (owned by the consumers, run against this library)

- [ ] 7.1 Incus gateway library: raw relay matches `transport.messages()` and keeps half-close, and its drain deadline after the first end of stream no longer cuts an open direction that is still moving data; SFTP and NBD through it, with traffic continuing well past 5 s after each side ends first
- [ ] 7.2 Docker relay library: Cowboy stream matches `transport.messages()` and keeps writing after read EOF
- [ ] 7.3 Host refuses `:teals` with an identity key `Teals.config/1` names as unsupported (P-521, RSA outside 2048 to 4096 bits) and warns about client keys rustls cannot verify (migration step 1); host listener switchable between `:ssl` and `:teals`, with Docker's paths mounted on it for `docker`-scoped certificates only under `:teals`; then the acceptance list in the design's migration step 5, rollback, and revocation closing Docker and Incus streams in time

## 8. Packaging

- [ ] 8.1 `rustler_precompiled` build matrix for the three targets in design decision 12, and checksums
- [ ] 8.2 `cargo deny` and dependency updates in CI
- [ ] 8.3 Test on Linux and each published target, loading the stripped release artifact itself (the empty skeleton NIF loaded even when 1.86's strip broke real ones)
- [ ] 8.4 Publish only with the maintainer's authorization
