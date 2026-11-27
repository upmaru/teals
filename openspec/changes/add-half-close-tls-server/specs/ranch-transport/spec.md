## ADDED Requirements

### Requirement: Ranch can run a listener with the transport

`Teals.Ranch` SHALL implement the server side of `ranch_transport`, including
TCP and Unix domain listeners, with the configuration handle given in
`socket_opts`. Client-side callbacks SHALL return `{:error, :not_supported}`.
`ranch` MUST remain an optional dependency.

#### Scenario: Listener accepts a connection

- **WHEN** a Ranch listener uses the transport and a TLS 1.3 client connects
- **THEN** the protocol process receives a socket after the handshake

#### Scenario: Failed handshake

- **WHEN** a client's handshake fails
- **THEN** the connection is closed and the listener keeps accepting

#### Scenario: Ranch is absent

- **WHEN** a project depends on `:teals` without `ranch`
- **THEN** it compiles and the core API works

### Requirement: Distinct message tags

`messages/0` SHALL return `{:teals, :teals_closed, :teals_error,
:teals_passive}`, and every message SHALL carry the same socket term the owner
holds.

#### Scenario: Active-once data

- **WHEN** the owner sets `active: :once` and data arrives
- **THEN** it receives exactly one `{:teals, socket, data}`

### Requirement: Socket options used by Cowboy and gateway relays

`setopts` SHALL accept `active`, `send_timeout`, `send_timeout_close`, `buffer`
and `half_close`. `buffer` SHALL cap the plaintext in one data message, up to
64 KiB. Other options SHALL return `{:error, :einval}`, except those in the
next requirement.

#### Scenario: Raw relay prepares a taken-over socket

- **WHEN** a relay sets `active: false`, `exit_on_close: false` and
  `buffer: 16384`, then arms the socket
- **THEN** each call returns `:ok` and no data message exceeds 16,384 bytes

### Requirement: Close-time socket options do not lose data

The transport SHALL ignore `linger` and `exit_on_close`, so that options set by
a protocol during close cannot discard queued data.

#### Scenario: Protocol sets zero linger

- **WHEN** a protocol shuts down writing, sets `linger: {true, 0}` and exits
- **THEN** a reading client still receives the complete response
