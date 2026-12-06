if Code.ensure_loaded?(ThousandIsland.Transport) do
  defmodule Teals.ThousandIsland do
    @moduledoc """
    An optional Thousand Island transport for Bandit HTTPS over Teals.

    Set `transport_module: Teals.ThousandIsland` in Bandit's
    `thousand_island_options` and supply the HTTPS certificate and key paths
    to Bandit. Its enabled HTTP versions determine ALPN. Pass Teals client
    verification options under `transport_options: [teals: [...]]`.

    The peer's TLS `close_notify` ends the connection after already queued
    writes. Plug can read the peer certificate with
    `Plug.Conn.get_peer_data/1`.
    """

    @behaviour ThousandIsland.Transport

    alias Teals.{Connection, Socket}
    alias ThousandIsland.Transport

    # Only the acceptor can turn a listener into a socket eligible for a handshake.
    defmodule Listener do
      @moduledoc false
      defstruct [:tcp, :config]
    end

    defmodule Accepted do
      @moduledoc false
      defstruct [:tcp, :config]
    end

    @tcp_options ~w(backlog bind_to_device buffer delay_send dontroute fd high_msgq_watermark
                    high_watermark ifaddr inet_backend ip ipv6_v6only keepalive low_msgq_watermark
                    low_watermark netns nodelay nopush priority recbuf reuseaddr reuseport
                    reuseport_lb sndbuf send_timeout send_timeout_close show_econnreset tos
                    tclass ttl)a
    @teals_options [:verify, :cacertfile, :cacerts, :close_timeout]
    @logical_options [:active, :buffer, :send_timeout, :send_timeout_close]
    @file_chunk 64 * 1024

    @impl true
    def listen(port, options) do
      with {:ok, tls, tcp} <- split_options(options),
           {:ok, config} <- Teals.config(tls),
           {:ok, socket} <- :gen_tcp.listen(port, tcp) do
        {:ok, %Listener{tcp: socket, config: config}}
      end
    end

    @impl true
    def accept(%Listener{tcp: tcp, config: config}) do
      with {:ok, socket} <- :gen_tcp.accept(tcp),
           do: {:ok, %Accepted{tcp: socket, config: config}}
    end

    @impl true
    def handshake(socket), do: handshake(socket, :infinity)

    @impl true
    def handshake(%Accepted{tcp: tcp, config: config}, timeout),
      do: Teals.handshake(tcp, config, timeout, :ssl)

    @impl true
    def upgrade(_socket, _options), do: {:error, :unsupported_upgrade}

    @impl true
    def controlling_process(%Socket{} = socket, owner),
      do: Teals.controlling_process(socket, owner)

    def controlling_process(%Accepted{tcp: tcp}, owner),
      do: :gen_tcp.controlling_process(tcp, owner)

    @impl true
    defdelegate recv(socket, length, timeout), to: Teals

    @impl true
    defdelegate send(socket, data), to: Teals

    @impl true
    def sendfile(socket, filename, offset, length)
        when is_integer(offset) and offset >= 0 and is_integer(length) and length >= 0 do
      with {:ok, file} <- :file.open(filename, [:read, :raw, :binary]) do
        try do
          send_file(socket, file, offset, length, 0)
        after
          :file.close(file)
        end
      end
    end

    def sendfile(_socket, _filename, _offset, _length), do: {:error, :badarg}

    @impl true
    def getopts(%Socket{pid: pid}, names), do: Connection.getopts(pid, names)

    @impl true
    def setopts(%Socket{} = socket, options) do
      if Enum.all?(options, &compatible_option?/1) do
        Teals.setopts(socket, Enum.filter(options, &logical_option?/1))
      else
        {:error, :einval}
      end
    end

    @impl true
    defdelegate shutdown(socket, how), to: Teals

    @impl true
    def close(%Socket{} = socket), do: Teals.close(socket)
    def close(%Listener{tcp: tcp}), do: :gen_tcp.close(tcp)
    def close(%Accepted{tcp: tcp}), do: :gen_tcp.close(tcp)

    @impl true
    def sockname(socket), do: :inet.sockname(socket.tcp)

    @impl true
    def peername(socket), do: :inet.peername(socket.tcp)

    @impl true
    defdelegate peercert(socket), to: Teals

    @impl true
    def secure?, do: true

    @impl true
    def getstat(socket), do: :inet.getstat(socket.tcp)

    @impl true
    defdelegate negotiated_protocol(socket), to: Teals

    @impl true
    def connection_information(%Socket{} = socket) do
      case Teals.negotiated_protocol(socket) do
        {:error, :closed} -> {:error, :closed}
        _ -> {:ok, [protocol: :"tlsv1.3"]}
      end
    end

    defp split_options(options) do
      with {:ok, tls, tcp} <- Enum.reduce_while(options, {:ok, [], []}, &split_option/2) do
        {raw, tcp} = tcp |> Enum.reverse() |> Enum.split_with(&match?({:raw, _, _, _}, &1))

        {backend, tcp} =
          Enum.split_with(Transport.resolve_options(tcp), &match?({:inet_backend, _}, &1))

        {:ok, tls, backend ++ tcp ++ raw}
      end
    end

    defp split_option({key, path}, {:ok, tls, tcp}) when key in [:certfile, :keyfile] do
      path = if is_list(path), do: List.to_string(path), else: path
      add_tls_option(key, path, tls, tcp)
    end

    # Bandit appends the protocol list it built, so an explicit override appears twice.
    defp split_option({:alpn_preferred_protocols, protocols}, {:ok, tls, tcp}),
      do: add_tls_option(:alpn, protocols, tls, tcp)

    defp split_option({:teals, options}, {:ok, tls, tcp}) when is_list(options) do
      case Enum.find(options, fn option ->
             not match?({key, _} when key in @teals_options, option)
           end) do
        nil -> {:cont, {:ok, tls ++ options, tcp}}
        {key, _} -> {:halt, {:error, {:unsupported_option, key}}}
        _ -> {:halt, {:error, {:invalid_option, :teals}}}
      end
    end

    # Plug.SSL.configure/1 adds these defaults for OTP's legacy TLS versions.
    defp split_option({key, true}, acc) when key in [:reuse_sessions, :secure_renegotiate],
      do: {:cont, acc}

    defp split_option({key, _} = option, {:ok, tls, tcp}) when key in @tcp_options,
      do: {:cont, {:ok, tls, [option | tcp]}}

    defp split_option({:raw, _, _, _} = option, {:ok, tls, tcp}),
      do: {:cont, {:ok, tls, [option | tcp]}}

    defp split_option(option, {:ok, tls, tcp}) when option in [:inet, :inet6],
      do: {:cont, {:ok, tls, [option | tcp]}}

    defp split_option(option, acc)
         when option in [
                :binary,
                {:mode, :binary},
                {:active, false},
                {:packet, :raw},
                {:packet, 0}
              ],
         do: {:cont, acc}

    defp split_option({key, _}, _acc), do: {:halt, {:error, {:unsupported_option, key}}}

    defp split_option(key, _acc) when is_atom(key),
      do: {:halt, {:error, {:unsupported_option, key}}}

    defp split_option(_option, _acc), do: {:halt, {:error, {:invalid_option, :transport_options}}}

    defp add_tls_option(key, value, tls, tcp) do
      if Keyword.has_key?(tls, key),
        do: {:halt, {:error, {:unsupported_option, key}}},
        else: {:cont, {:ok, [{key, value} | tls], tcp}}
    end

    defp compatible_option?(option)
         when option in [:binary, {:mode, :binary}, {:packet, :raw}, {:packet, 0}],
         do: true

    defp compatible_option?(option), do: logical_option?(option)

    defp logical_option?({key, _}), do: key in @logical_options
    defp logical_option?(_option), do: false

    defp send_file(_socket, _file, _offset, sent, sent) when sent > 0, do: {:ok, sent}

    defp send_file(socket, file, offset, length, sent) do
      read_size = if length == 0, do: @file_chunk, else: min(length - sent, @file_chunk)

      with {:ok, data} <- :file.pread(file, offset, read_size),
           :ok <- Teals.send(socket, data) do
        size = byte_size(data)
        send_file(socket, file, offset + size, length, sent + size)
      else
        :eof when length == 0 -> {:ok, sent}
        :eof -> {:error, :eof}
        {:error, _} = error -> error
      end
    end
  end
end
