# Proposal

## Why

Bandit applications need a way to terminate HTTPS with Teals and negotiate hybrid post-quantum key exchange while keeping Bandit as their HTTP server. Bandit exposes a Thousand Island transport hook that can connect its existing Plug and WebSock handling to Teals.

## What Changes

- Add an opt-in `Teals.ThousandIsland` transport for a supervised Bandit HTTPS listener. Use Bandit's certificate paths and ALPN configuration to build a Teals TLS 1.3 configuration once per listener.
- Support HTTP/1.1, HTTP/2, and HTTP/1.1 WebSocket upgrades. Expose client certificates through the standard Plug peer-data API.
- Preserve Teals' existing TLS group negotiation, including `X25519MLKEM768` and classical fallback. Give Bandit connections full-close semantics on a TLS `close_notify` so the handler can finish promptly.
- Document a minimal Bandit child specification, an mTLS example, and how to verify the negotiated key exchange.

## Capabilities

### New Capabilities

- `bandit-transport` provides opt-in HTTPS for Bandit over Teals through the Thousand Island transport interface.

### Modified Capabilities

## Impact

- An Elixir transport and an internal socket notification path for Thousand Island's active-mode message format.
- Thousand Island is optional for Teals consumers. Bandit is needed for integration tests and is an explicit dependency of applications that choose Bandit.
- The initial qualification targets Bandit 1.15.x and Thousand Island 1.6.x. CI and the README will record the versions exercised.
