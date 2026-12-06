# Tasks

## 1. Listener and transport lifecycle

- [x] 1.1 Add the optional Thousand Island dependency and the Bandit integration test dependency. Resolve Bandit 1.15.x with Thousand Island 1.6.x in the test lockfile. Verify a standalone Teals consumer still compiles and can create a TLS configuration with neither dependency and that starting Teals alone creates no listener.
- [x] 1.2 Add the conditional `Teals.ThousandIsland` transport with passive listen, accept, owner handoff, address and close callbacks. Build a configuration once from Bandit's normalized certificate paths, ALPN and Teals verification options. Test port zero, invalid identity, and rejection of unsupported TLS settings with the normal Bandit child.
- [x] 1.3 Implement the timed handshake and connected-socket operations. Test that a valid request reaches a Plug after TLS 1.2 and timed-out handshakes fail in isolation. Exercise peer and local addresses, TLS 1.3 connection metadata, and a file response with a nonzero offset spanning multiple encrypted chunks.

## 2. Active delivery and connection shutdown

- [x] 2.1 Add the internal Bandit socket policy for SSL-tagged notifications and full close on a peer's `close_notify`. Test active-once ordering, owner transfer, terminal TLS error and close delivery, including data and `close_notify` arriving together. Run the existing Teals, Ranch and Cowboy socket tests to verify their message and half-close contracts.
- [x] 2.2 Test text and binary WebSocket frames in both directions. Exercise a client TLS close without a WebSocket Close frame, truncated TCP, and a server-sent Close frame followed by TLS shutdown. Assert prompt handler cleanup with an infinite read timeout and a successful new connection after a peer abort.

## 3. HTTPS behavior and documentation

- [x] 3.1 Test two requests on one HTTP/1.1 connection with and without ALPN, an HTTP/2 request over negotiated `h2`, and each HTTP version disabled in turn. Assert the Plug sees `:https` and that ALPN follows Bandit's protocol options.
- [x] 3.2 Test trusted client DER and anonymous peer data on separate connections, repeated requests on the authenticated connection, and rejection of missing or untrusted client certificates in required mode. Assert verification failures never invoke the Plug.
- [x] 3.3 Reuse the Go client TLS group reporting to assert `X25519MLKEM768` and classical X25519 on successful Bandit HTTPS responses. Add a copyable supervised Bandit configuration, an mTLS example, how to check negotiation, and the listener's TLS shutdown behavior to the README. Run the examples against the documented dependency pair.

## 4. Consumer and repository verification

- [x] 4.1 Compile a fresh consumer depending on Teals and Bandit without Ranch or Cowboy. Run the documented child against a TLS client and confirm the standard Bandit transport still works in a separate listener.
- [x] 4.2 Run `mise run check` and the platform CI jobs. Record tested versions, platforms, and handshake, HTTP/2 and WebSocket results in OpenSpec before claiming support.

## Verification results

- The test lockfile and a fresh Bandit consumer resolved Bandit 1.15.0,
  Thousand Island 1.6.0, and Plug 1.20.4. Local tests used Elixir 1.19.5,
  OTP 27.3.4.16, Rust 1.100.0, and Go 1.25.14.
- The 18 Bandit integration tests on macOS and Linux arm64 covered supervised startup
  and invalid identity, TLS 1.2 and silent handshake rejection, HTTP/1.1
  keep-alive with and without ALPN, HTTP/2 over `h2`, protocol-disable
  settings, an offset file response, and HTTPS peer and local metadata.
  They also covered mTLS rejection before the Plug, trusted DER and anonymous
  peer data, exact hybrid and classical group selection, active-once socket
  ownership and ordering, and WebSocket termination on TLS close and TCP
  truncation. A server-sent WebSocket Close frame preceded TLS
  `close_notify`.
- A fresh Teals-only Mix project compiled and started Teals with Bandit,
  Thousand Island, Ranch, and Cowboy absent. Startup opened no VM ports,
  even with `PHX_SERVER` enabled and an invalid `PORT`. It then created a
  TLS configuration.
- A fresh Mix project with Teals and Bandit ran the README child on a
  loopback ephemeral port. OpenSSL 3.6.5 verified the server certificate and
  received HTTP 200 with both `X25519MLKEM768` and X25519. The README
  mTLS configuration accepted an issued client certificate and rejected an
  anonymous client. Teals and stock Bandit HTTPS listeners served requests
  side by side with Ranch and Cowboy absent.
- The rejection tests confirm the handshake error through Thousand Island
  telemetry. A client can observe TCP closing before its TLS API reports
  the alert.
- Local `mise run check`, `mise run load`, and `mise run asan` passed on
  macOS 27.2.1 arm64 and Debian 12 Linux arm64. The canonical and sanitizer
  runs each completed 221 Elixir tests on macOS and 198 on Linux with zero
  failures. The Linux container lacked the Incus and Docker clients, which
  were available for the macOS runs. All six load tests passed on each host.
- [Hosted CI](https://github.com/upmaru/teals/actions/runs/47625376098)
  passed all six jobs on implementation commit `00f462b` in draft PR #38.
  The [Ubuntu 24.04 library job](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550735)
  ran 221 Elixir tests and the [macOS 15 library job](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550750)
  ran 198, with zero failures. Both ran the 18 Bandit integration tests,
  including TLS handshake handling, HTTP/2, and WebSocket shutdown, and
  passed all six load tests. AddressSanitizer passed on
  [Ubuntu](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550832)
  and [macOS](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550840).
  The [fuzz](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550574)
  and [Cargo deny](https://github.com/upmaru/teals/actions/runs/47625376098/job/146005550713)
  jobs passed.
