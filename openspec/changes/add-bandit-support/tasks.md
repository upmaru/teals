# Tasks

## 1. Listener and transport lifecycle

- [ ] 1.1 Add the optional Thousand Island dependency and the Bandit integration test dependency. Resolve Bandit 1.15.x with Thousand Island 1.6.x in the test lockfile. Verify a standalone Teals consumer still compiles and can create a TLS configuration with neither dependency and that starting Teals alone creates no listener.
- [ ] 1.2 Add the conditional `Teals.ThousandIsland` transport with passive listen, accept, owner handoff, address and close callbacks. Build a configuration once from Bandit's normalized certificate paths, ALPN and Teals verification options. Test port zero, invalid identity, and rejection of unsupported TLS settings with the normal Bandit child.
- [ ] 1.3 Implement the timed handshake and connected-socket operations. Test that a valid request reaches a Plug after TLS 1.2 and timed-out handshakes fail in isolation. Exercise peer and local addresses, TLS 1.3 connection metadata, and a file response with a nonzero offset spanning multiple encrypted chunks.

## 2. Active delivery and connection shutdown

- [ ] 2.1 Add the internal Bandit socket policy for SSL-tagged notifications and full close on a peer's `close_notify`. Test active-once ordering, owner transfer, terminal TLS error and close delivery, including data and `close_notify` arriving together. Run the existing Teals, Ranch and Cowboy socket tests to verify their message and half-close contracts.
- [ ] 2.2 Test text and binary WebSocket frames in both directions. Exercise a client TLS close without a WebSocket Close frame, truncated TCP, and a server-sent Close frame followed by TLS shutdown. Assert prompt handler cleanup with an infinite read timeout and a successful new connection after a peer abort.

## 3. HTTPS behavior and documentation

- [ ] 3.1 Test two requests on one HTTP/1.1 connection with and without ALPN, an HTTP/2 request over negotiated `h2`, and each HTTP version disabled in turn. Assert the Plug sees `:https` and that ALPN follows Bandit's protocol options.
- [ ] 3.2 Test trusted client DER and anonymous peer data on separate connections, repeated requests on the authenticated connection, and rejection of missing or untrusted client certificates in required mode. Assert verification failures never invoke the Plug.
- [ ] 3.3 Reuse the Go client TLS group reporting to assert `X25519MLKEM768` and classical X25519 on successful Bandit HTTPS responses. Add a copyable supervised Bandit configuration, an mTLS example, how to check negotiation, and the listener's TLS shutdown behavior to the README. Run the examples against the documented dependency pair.

## 4. Consumer and repository verification

- [ ] 4.1 Compile a fresh consumer depending on Teals and Bandit without Ranch or Cowboy. Run the documented child against a TLS client and confirm the standard Bandit transport still works in a separate listener.
- [ ] 4.2 Run `mise run check` and the platform CI jobs. Record tested versions, platforms, and handshake, HTTP/2 and WebSocket results in OpenSpec before claiming support.
