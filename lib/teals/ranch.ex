# Ranch is an optional dependency: without it this module is not defined, and
# the rest of the library compiles and works.
if Code.ensure_loaded?(:ranch_transport) do
  defmodule Teals.Ranch do
    @moduledoc """
    A Ranch transport for `Teals` sockets: the server side of
    `:ranch_transport`, on TCP or Unix domain listeners.

    Give the configuration from `Teals.config/1` as `config` in the listener's
    `socket_opts`, beside the usual `:ranch_tcp` options:

        {:ok, config} = Teals.config(certfile: "server.pem", keyfile: "key.pem")

        :ranch.start_listener(:api, Teals.Ranch,
          %{socket_opts: [port: 8443, config: config]},
          :cowboy_clear, %{
            env: %{dispatch: dispatch},
            stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
          })

    Under Cowboy, `Teals.Cowboy.StreamHandler` makes the client certificate
    readable through `:cowboy_req.cert/1` and `Plug.Conn.get_peer_data/1`.

    A Unix domain listener takes `ip: {:local, path}` and `port: 0`.

    Listening and accepting are `:ranch_tcp`'s, with its option defaults: the
    TCP socket beneath each connection has `send_timeout` 30 s with
    `send_timeout_close`, so writing fails if the peer reads nothing for that
    long. `Teals.setopts/2`'s `send_timeout` is separate and applies to each
    `send`.

    The handshake runs in `handshake/2` (`:ranch.handshake/1,2`), which
    returns a `Teals.Socket`; the protocol process becomes its owner. A failed
    handshake closes the connection, and the listener keeps accepting.
    `recv_proxy_header/2` reads a PROXY protocol header before it.

    `messages/0` returns `{:teals, :teals_closed, :teals_error,
    :teals_passive}`; the owner also gets `{:teals_read_closed, socket}` when
    the peer ends writing first (see `Teals`).

    `setopts/2` takes the options `Teals.setopts/2` takes (`active`,
    `send_timeout`, `send_timeout_close`, `half_close` and `buffer`), and
    accepts and ignores `linger` and `exit_on_close`, so that a protocol
    setting zero linger while it closes cannot drop data already sent. Any
    other option returns `{:error, :einval}`. `getopts/2` supports none.

    Client-side callbacks return `{:error, :not_supported}`.

    To change the TLS configuration of a running listener, suspend it, set
    transport options with the new `config` and resume it; connections already
    accepted keep the configuration they started with.
    """

    @behaviour :ranch_transport

    alias Teals.{Config, Socket}

    defmodule Listener do
      @moduledoc false
      # A listening TCP socket and the configuration its connections use.
      @enforce_keys [:tcp, :config]
      defstruct @enforce_keys
    end

    defmodule Accepted do
      @moduledoc false
      # An accepted TCP socket before its handshake.
      @enforce_keys [:tcp, :config]
      defstruct @enforce_keys
    end

    @messages {:teals, :teals_closed, :teals_error, :teals_passive}

    @impl true
    def name, do: :teals

    @impl true
    def secure, do: true

    @impl true
    def messages, do: @messages

    @impl true
    def listen(trans_opts) when is_map(trans_opts) do
      case take_config(trans_opts) do
        {:ok, config, trans_opts} ->
          with {:ok, tcp} <- :ranch_tcp.listen(trans_opts),
               do: {:ok, %Listener{tcp: tcp, config: config}}

        :error ->
          {:error, :no_config}
      end
    end

    @impl true
    def accept(%Listener{tcp: tcp, config: config}, timeout) do
      with {:ok, socket} <- :ranch_tcp.accept(tcp, timeout),
           do: {:ok, %Accepted{tcp: socket, config: config}}
    end

    # The calling process, Cowboy's connection process under Cowboy, keeps the
    # socket and the accepted certificate for Teals.Cowboy.StreamHandler.
    @impl true
    def handshake(%Accepted{tcp: tcp, config: config}, timeout) do
      with {:ok, socket} <- Teals.handshake(tcp, config, timeout) do
        cert =
          case Teals.peercert(socket) do
            {:ok, der} -> der
            {:error, _} -> :undefined
          end

        Process.put(__MODULE__, {socket, cert})
        {:ok, socket}
      end
    end

    @doc false
    # The socket and client certificate (DER, or :undefined) of the last
    # handshake in this process, or nil.
    @spec connection() :: {Socket.t(), binary() | :undefined} | nil
    def connection, do: Process.get(__MODULE__)

    @impl true
    def handshake(socket, [], timeout), do: handshake(socket, timeout)
    def handshake(_socket, _opts, _timeout), do: {:error, :einval}

    @impl true
    def handshake_continue(_socket, _timeout), do: {:error, :not_supported}

    @impl true
    def handshake_continue(_socket, _opts, _timeout), do: {:error, :not_supported}

    @impl true
    def handshake_cancel(_socket), do: :ok

    @impl true
    def connect(_host, _port, _opts), do: {:error, :not_supported}

    @impl true
    def connect(_host, _port, _opts, _timeout), do: {:error, :not_supported}

    @impl true
    def recv(%Socket{} = socket, length, timeout), do: Teals.recv(socket, length, timeout)

    @impl true
    def recv_proxy_header(%Accepted{tcp: tcp}, timeout),
      do: :ranch_tcp.recv_proxy_header(tcp, timeout)

    @impl true
    def send(%Socket{} = socket, data), do: Teals.send(socket, data)

    @impl true
    def sendfile(socket, file), do: sendfile(socket, file, 0, 0, [])

    @impl true
    def sendfile(socket, file, offset, bytes), do: sendfile(socket, file, offset, bytes, [])

    # Read in chunks and sent with send/2, since the data must be encrypted.
    @impl true
    def sendfile(%Socket{} = socket, file, offset, bytes, opts),
      do: :ranch_transport.sendfile(__MODULE__, socket, file, offset, bytes, opts)

    @impl true
    def setopts(%Socket{} = socket, opts) when is_list(opts) do
      if Enum.all?(opts, &valid?/1) do
        Teals.setopts(socket, Enum.reject(opts, &ignored?/1))
      else
        {:error, :einval}
      end
    end

    @impl true
    def getopts(_socket, _opts), do: {:error, :einval}

    # The TCP socket's counts, of ciphertext.
    @impl true
    def getstat(socket), do: :inet.getstat(tcp(socket))

    @impl true
    def getstat(socket, names), do: :inet.getstat(tcp(socket), names)

    @impl true
    def controlling_process(%Socket{} = socket, pid), do: Teals.controlling_process(socket, pid)

    def controlling_process(%Accepted{tcp: tcp}, pid), do: :gen_tcp.controlling_process(tcp, pid)

    @impl true
    def peername(socket), do: :inet.peername(tcp(socket))

    @impl true
    def sockname(socket), do: :inet.sockname(tcp(socket))

    @impl true
    def peercert(%Socket{} = socket), do: Teals.peercert(socket)

    @impl true
    def negotiated_protocol(%Socket{} = socket), do: Teals.negotiated_protocol(socket)

    @impl true
    def shutdown(%Socket{} = socket, how), do: Teals.shutdown(socket, how)

    # Ranch also closes an accepted socket whose handshake failed, and a
    # listening one.
    @impl true
    def close(%Socket{} = socket), do: Teals.close(socket)
    def close(%Accepted{tcp: tcp}), do: :gen_tcp.close(tcp)
    def close(%Listener{tcp: tcp}), do: :gen_tcp.close(tcp)

    # Removes a Unix domain socket's file, as :ranch_tcp does.
    @impl true
    def cleanup(trans_opts), do: :ranch_tcp.cleanup(trans_opts)

    @impl true
    def format_error(:no_config),
      do: ~c"no Teals configuration: give Teals.config/1's result as config in socket_opts"

    def format_error(reason), do: :ranch_tcp.format_error(reason)

    defp take_config(%{socket_opts: opts} = trans_opts) when is_list(opts) do
      case List.keyfind(opts, :config, 0) do
        {:config, %Config{} = config} ->
          {:ok, config, %{trans_opts | socket_opts: List.keydelete(opts, :config, 0)}}

        _ ->
          :error
      end
    end

    defp take_config(_trans_opts), do: :error

    defp tcp(%Socket{tcp: tcp}), do: tcp
    defp tcp(%Accepted{tcp: tcp}), do: tcp
    defp tcp(%Listener{tcp: tcp}), do: tcp

    # linger and exit_on_close are checked as :inet would, then dropped.
    defp valid?({:linger, {on, seconds}}) when is_boolean(on) and is_integer(seconds),
      do: seconds >= 0

    defp valid?({:linger, _}), do: false
    defp valid?({:exit_on_close, close}), do: is_boolean(close)
    defp valid?({_key, _value}), do: true
    defp valid?(_opt), do: false

    defp ignored?({key, _value}), do: key in [:linger, :exit_on_close]
  end
end
