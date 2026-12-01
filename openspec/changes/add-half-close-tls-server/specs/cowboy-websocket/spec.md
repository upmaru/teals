## ADDED Requirements

### Requirement: Cowboy WebSockets over the transport

With `Teals.Cowboy.StreamHandler` configured, an HTTP/1.1 upgrade to
`cowboy_websocket`, directly or through Plug, SHALL exchange frames in both
directions, support pausing and resuming input (`{:active, false}` and
`{:active, true}`), and report the client certificate to the upgrade request as
for any other request.

#### Scenario: Frames both ways with flow control

- **WHEN** a client and the handler exchange text and binary frames, and the
  handler pauses input, then resumes it
- **THEN** all frames arrive in order and none are lost across the pause

#### Scenario: Certificate on the upgrade request

- **WHEN** a client with an accepted certificate opens a WebSocket through Plug
- **THEN** `Plug.Conn.get_peer_data/1` in the upgrading request returns it

### Requirement: Peer close_notify ends a WebSocket

When a stream switches protocol to `cowboy_websocket`, the stream handler SHALL
set `half_close: false` on the socket before Cowboy takes over. The peer's
`close_notify` SHALL then end the WebSocket as `{:error, :closed}`, and its
handler SHALL NOT receive `{:teals_read_closed, socket}`.

#### Scenario: Client sends close_notify without a Close frame

- **WHEN** a WebSocket client with `idle_timeout: :infinity` on the server
  sends `close_notify`
- **THEN** the handler's `terminate/3` runs with `{:error, :closed}` and the
  connection closes

#### Scenario: close_notify before the takeover

- **WHEN** the client sends `close_notify` with its upgrade request, so that it
  arrives before the switch
- **THEN** the connection closes without starting the WebSocket handler, since
  writing ends with `half_close: false` and Cowboy cannot send its 101 response

#### Scenario: Stream handler not configured

- **WHEN** the stream handler is not configured and a WebSocket client sends
  `close_notify`
- **THEN** the handler's `websocket_info/2` receives
  `{:teals_read_closed, socket}`, as documented

### Requirement: Closing handshake reaches the client

A Close frame that the server sends before its WebSocket process exits SHALL
reach a client that is reading, followed by `close_notify`.

#### Scenario: Server closes the WebSocket

- **WHEN** the handler returns a `{:close, 1000, reason}` command
- **THEN** the client receives that Close frame, then `close_notify`, and the
  connection closes
