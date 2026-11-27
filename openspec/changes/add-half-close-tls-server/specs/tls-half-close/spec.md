## ADDED Requirements

### Requirement: Peer close_notify ends only reading

When the peer sends `close_notify`, the library SHALL deliver all earlier data,
then report read EOF, and MUST keep `send` working. It MUST NOT send its own
`close_notify` in reply.

#### Scenario: Reply after read EOF

- **WHEN** a client closes its write side and keeps reading
- **THEN** the server reads EOF, sends a reply, and the client receives all of it

#### Scenario: Data and close_notify arrive together

- **WHEN** data and `close_notify` arrive in the same read
- **THEN** the data is delivered before read EOF

#### Scenario: FIN after close_notify

- **WHEN** the client then shuts down its TCP write side
- **THEN** the server can still send

### Requirement: Read EOF is distinct from closure

While the server's write side is open, every passive `recv` after read EOF
SHALL return `{:error, :read_closed}`, and an armed owner SHALL receive
`{:teals_read_closed, socket}`. Delivering that message SHALL disarm the socket
without a passive message, and each later arm SHALL deliver it once more.

#### Scenario: EOF before a takeover to another process

- **WHEN** read EOF is reported to one owner and ownership then moves
- **THEN** the new owner receives `{:teals_read_closed, socket}` after arming

#### Scenario: EOF before a takeover in the same process

- **WHEN** read EOF is reported to a process that ignores it and later arms the
  socket again
- **THEN** it receives `{:teals_read_closed, socket}` once more

#### Scenario: Message is not repeated while armed

- **WHEN** an owner sets `active: true` after read EOF
- **THEN** it receives `{:teals_read_closed, socket}` once and nothing more
  until it arms again

#### Scenario: Both directions ended

- **WHEN** the server has shut down writing and the peer sends `close_notify`
- **THEN** the owner is told the connection is closed

### Requirement: Truncation is an error

A TCP end without `close_notify` MUST be reported as `:truncated`, never as read
EOF or a clean close.

#### Scenario: Cut stream

- **WHEN** the peer shuts down TCP after some data without `close_notify`
- **THEN** the data is delivered and the next result is `:truncated`

### Requirement: Server can close its write side first

`shutdown(socket, :write)` SHALL send `close_notify` after all queued data, then
shut down the TCP write side, and receiving MUST continue. Later sends SHALL
return `{:error, :write_closed}`.

#### Scenario: Server finishes first

- **WHEN** the server shuts down writing while the client still sends
- **THEN** the client reads EOF after all data and the server receives the rest

### Requirement: Half-close can be turned off for a socket

The socket option `half_close` SHALL default to `true`. With `half_close:
false`, the peer's `close_notify` SHALL be reported after all earlier data as
the end of the connection (`{:teals_closed, socket}` or `{:error, :closed}`),
the server SHALL close its write side after queued data, and later sends SHALL
return `{:error, :closed}`. If read EOF happened before the option was set, the
next arm or `recv` SHALL report the connection closed.

#### Scenario: Peer closes with half-close off

- **WHEN** `half_close` is `false` and the peer sends data, then `close_notify`
- **THEN** the owner receives the data, then `{:teals_closed, socket}`

#### Scenario: Turned off after read EOF

- **WHEN** read EOF was already reported and the owner then sets `half_close:
  false` and arms the socket
- **THEN** it receives `{:teals_closed, socket}`

### Requirement: Close is bounded

`close/1` SHALL stop accepting data, try to deliver queued data and
`close_notify`, and MUST return within `close_timeout` even if the peer does
not read.

#### Scenario: Stalled peer

- **WHEN** `close/1` is called while the peer has stopped reading
- **THEN** it returns within `close_timeout` and the socket is closed
