# Cowboy is an optional dependency: without it, or without Ranch (which
# Teals.Ranch needs), this module is not defined.
if Code.ensure_loaded?(:cowboy_stream) and Code.ensure_loaded?(:ranch_transport) do
  defmodule Teals.Cowboy.StreamHandler do
    @moduledoc """
    A Cowboy stream handler for listeners on `Teals.Ranch`. Put it first:

        :ranch.start_listener(:api, Teals.Ranch,
          %{socket_opts: [port: 8443, config: config]},
          :cowboy_clear, %{
            env: %{dispatch: dispatch},
            stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
          })

    It does two things:

      * **Identity.** Cowboy reads a client certificate only from `:ssl`
        sockets. The handler gives every request the certificate the TLS
        handshake accepted, so `:cowboy_req.cert/1` and
        `Plug.Conn.get_peer_data/1` return it in DER as they would over
        `:ssl`, or `:undefined` and `nil` when the client sent none. Without
        the handler no certificate is reported.

      * **WebSockets.** RFC 6455 has no half-close, so when a stream switches
        protocol to `:cowboy_websocket` the handler sets `half_close: false` on
        the socket before Cowboy takes over: the peer's `close_notify` then ends
        the WebSocket as `{:error, :closed}`, as it would over `:ssl`. If it
        arrived before the switch, writing ends too, Cowboy cannot send its
        101 response and closes the connection, and the WebSocket handler
        never starts. Without the stream handler, the WebSocket handler's
        `websocket_info/2` receives `{:teals_read_closed, socket}` instead.
        A switch to any other module keeps half-close.

    Only HTTP/1.1 is supported.
    """

    @behaviour :cowboy_stream

    alias Teals.Socket

    defstruct [:next, :socket]

    @impl true
    def init(stream_id, req, opts) do
      {socket, req} =
        case Teals.Ranch.connection() do
          {%Socket{} = socket, cert} -> {socket, Map.put(req, :cert, cert)}
          nil -> {nil, req}
        end

      {commands, next} = :cowboy_stream.init(stream_id, req, opts)
      state = %__MODULE__{next: next, socket: socket}
      {commands(commands, state), state}
    end

    @impl true
    def data(stream_id, fin, data, %__MODULE__{next: next} = state) do
      {commands, next} = :cowboy_stream.data(stream_id, fin, data, next)
      state = %{state | next: next}
      {commands(commands, state), state}
    end

    @impl true
    def info(stream_id, info, %__MODULE__{next: next} = state) do
      {commands, next} = :cowboy_stream.info(stream_id, info, next)
      state = %{state | next: next}
      {commands(commands, state), state}
    end

    @impl true
    def terminate(stream_id, reason, %__MODULE__{next: next}),
      do: :cowboy_stream.terminate(stream_id, reason, next)

    @impl true
    def early_error(stream_id, reason, partial_req, resp, opts),
      do: :cowboy_stream.early_error(stream_id, reason, partial_req, resp, opts)

    # Cowboy runs a switch_protocol command after the handlers have returned,
    # so the option is set before the takeover. After read EOF it ends writing
    # at once, and Cowboy's 101 response fails; a connection that has already
    # ended refuses it. Either way Cowboy finds that out itself.
    defp commands(commands, %__MODULE__{socket: %Socket{} = socket}) do
      if Enum.any?(commands, &match?({:switch_protocol, _, :cowboy_websocket, _}, &1)),
        do: Teals.setopts(socket, half_close: false)

      commands
    end

    defp commands(commands, _state), do: commands
  end
end
