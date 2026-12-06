defmodule Teals do
  @moduledoc """
  TLS 1.3 server sockets that keep the half-close TLS 1.3 allows, with Ranch,
  Cowboy and Bandit integrations, backed by rustls in a NIF.

  It provides `config/1`, `handshake/3` on an accepted TCP socket, passive
  `recv/3` and active mode, `send/2` from any process, half-close with
  `shutdown/2`, `controlling_process/2` and bounded `close/1`,
  `half_close: false` for sockets that should end on the peer's
  `close_notify`, the Ranch transport `Teals.Ranch`, and
  `Teals.Cowboy.StreamHandler`, which gives Cowboy and Plug the client
  certificate and ends WebSockets on the peer's `close_notify`.
  The optional `Teals.ThousandIsland` transport serves Bandit HTTPS.

  ## Connections

  `handshake/3` hands the accepted socket to a connection process, which
  owns it and holds the TLS session, with a writer process beside it for the
  blocking sends. The caller becomes the socket's owner (controlling process).
  When the owner exits, the connection closes as `close/1` does: what was
  already sent goes out, then `close_notify`, within `close_timeout`.

  TCP is read only during the handshake, while a `recv/3` waits and while the
  owner is in active mode, so a peer that sends faster than the owner reads
  is held back by TCP.

  ## Active mode

  With `setopts(socket, active: true | :once | n)` the owner receives, as
  `:gen_tcp` owners do:

    * `{:teals, socket, data}` - plaintext, at most 64 KiB per message, or
      the smaller `buffer` option (see `setopts/2`).
    * `{:teals_read_closed, socket}` - the peer sent `close_notify` after all
      earlier data, and the socket can still send. It sets the socket passive
      without a `:teals_passive` message, and each later arm reports it once
      more.
    * `{:teals_closed, socket}` - both directions have ended (or reading was
      shut down).
    * `{:teals_error, socket, reason}` - `:truncated` when TCP ended without
      `close_notify`, or why the connection failed. A failure is reported in
      any mode before the connection ends.
    * `{:teals_passive, socket}` - an `active: n` count reached 0.
  """

  # Teals.send/2 sends on a socket.
  import Kernel, except: [send: 2]

  alias Teals.{Config, Connection, Native, Socket}

  @verify_modes [:none, :request, :optional, :required]
  @options [
    :certfile,
    :cert,
    :keyfile,
    :key,
    :verify,
    :cacertfile,
    :cacerts,
    :alpn,
    :close_timeout
  ]

  @typedoc """
  Options for `config/1`.

    * `:certfile` or `:cert` - the server certificate chain, leaf first, as a
      PEM file path or PEM binary. Required.
    * `:keyfile` or `:key` - the leaf's private key (PKCS#8, PKCS#1 or SEC1),
      as a PEM file path or PEM binary. Required.
    * `:verify` - client certificate verification, `:none` (default),
      `:request`, `:optional` or `:required`. See below.
    * `:cacertfile` or `:cacerts` - the CA certificates that issue client
      certificates, as a PEM file path or PEM binary. Required for `:optional`
      and `:required`, refused otherwise.
    * `:alpn` - ALPN protocols to offer, in preference order, for example
      `["http/1.1"]`. Default none.
    * `:close_timeout` - milliseconds that closing may take to flush data
      already accepted, including when the socket's owner exits. Default
      1,000.

  Client verification modes:

    * `:none` - no certificate is asked for.
    * `:request` - a certificate is asked for, naming no CA. Any certificate
      is accepted, and none; the client must prove it holds the certificate's
      key. Nothing else in the certificate is checked, so a host that uses
      it to authenticate must decide trust itself, for example by
      fingerprint.
    * `:optional` - no certificate, or one issued by a configured CA.
    * `:required` - only a certificate issued by a configured CA.

  Server keys may be ECDSA P-256 or P-384, Ed25519, or RSA of 2048 to 4096
  bits. Only TLS 1.3 is offered.
  """
  @type config_option ::
          {:certfile, Path.t()}
          | {:cert, binary()}
          | {:keyfile, Path.t()}
          | {:key, binary()}
          | {:verify, Config.verify()}
          | {:cacertfile, Path.t()}
          | {:cacerts, binary()}
          | {:alpn, [binary()]}
          | {:close_timeout, pos_integer()}

  @typedoc "Why `config/1` refused its options."
  @type config_error ::
          {:unknown_option, atom()}
          | {:missing_option, atom()}
          | {:conflicting_options, [atom()]}
          | {:invalid_option, atom()}
          | {:unexpected_option, atom()}
          | {:file, atom(), File.posix()}
          | :no_certificate
          | :invalid_certificate
          | :invalid_key
          | :key_mismatch
          | {:unsupported_key, String.t()}
          | :no_cacerts
          | :invalid_cacerts
          | {:tls, String.t()}

  @doc """
  Validates a server configuration and builds it once, for use by every
  connection.

  Every configuration offers TLS 1.3 key exchange with `X25519MLKEM768`,
  X25519, P-256 and P-384. The first group in the client's preference list
  that the server supports is used.

  Returns `{:ok, config}`, or `{:error, reason}` without a configuration. An
  error never contains key material.

      {:ok, config} =
        Teals.config(
          certfile: "server.pem",
          keyfile: "server-key.pem",
          verify: :request,
          alpn: ["http/1.1"]
        )

  See `t:config_option/0` for the options.
  """
  @spec config([config_option()]) :: {:ok, Config.t()} | {:error, config_error()}
  def config(opts) when is_list(opts) do
    with :ok <- known(opts),
         {:ok, verify} <- verify(opts),
         {:ok, alpn} <- alpn(opts),
         {:ok, close_timeout} <- close_timeout(opts),
         {:ok, cert} <- pem(opts, :certfile, :cert, :required),
         {:ok, key} <- pem(opts, :keyfile, :key, :required),
         {:ok, cacerts} <- cacerts(opts, verify) do
      case Native.config_new(cert, key, verify, cacerts, alpn) do
        {:ok, handle} ->
          {:ok, %Config{handle: handle, verify: verify, alpn: alpn, close_timeout: close_timeout}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc """
  Performs a TLS 1.3 server handshake on an accepted, passive `:gen_tcp`
  socket, within `timeout` milliseconds.

  The caller must be the socket's controlling process. It becomes the owner of
  the returned `Teals.Socket`, which starts passive. On failure the socket is
  closed, after a TLS alert where one applies.

  Returns `{:ok, socket}` or `{:error, reason}`, where `reason` is `:timeout`,
  `:closed` (the peer ended the connection), `{:tls, message}` (the handshake
  failed, for example a client offering only TLS 1.2 or a certificate the
  verification mode refuses), `:not_owner` or an `:inet` error.
  """
  @spec handshake(:gen_tcp.socket(), Config.t(), timeout()) ::
          {:ok, Socket.t()} | {:error, term()}
  def handshake(tcp, %Config{} = config, timeout \\ :infinity)
      when timeout == :infinity or (is_integer(timeout) and timeout >= 0) do
    handshake(tcp, config, timeout, :teals)
  end

  @doc false
  @spec handshake(:gen_tcp.socket(), Config.t(), timeout(), :teals | :ssl) ::
          {:ok, Socket.t()} | {:error, term()}
  def handshake(tcp, %Config{} = config, timeout, notifications)
      when notifications in [:teals, :ssl] do
    {:ok, pid} = Connection.start(self(), config, notifications)

    case :gen_tcp.controlling_process(tcp, pid) do
      :ok ->
        Connection.handshake(pid, tcp, timeout)

      {:error, reason} ->
        GenServer.stop(pid)
        {:error, reason}
    end
  end

  @doc """
  Receives plaintext on a passive socket, as `:gen_tcp.recv/3` does. Only the
  owner may call it.

  With `length` 0 it returns all the data available, waiting for some if there
  is none. Otherwise it returns exactly `length` bytes, except that once
  reading has ended the remaining bytes come back even if fewer, before the
  reason. With `timeout` 0 it takes what has already arrived without waiting.

  Errors:

    * `:read_closed` - the peer sent `close_notify` and all earlier data has
      been received; the socket can still send.
    * `:truncated` - TCP ended without `close_notify`, so the data may be
      incomplete.
    * `:timeout` - nothing arrived in time; the connection stays usable.
    * `:closed` - the connection has ended.
    * `:not_owner` - the caller is not the owner.
    * `:einval` - the socket is in active mode.
    * `{:tls, message}` - the peer sent something TLS refuses; the connection
      ends.
  """
  @spec recv(Socket.t(), non_neg_integer(), timeout()) :: {:ok, binary()} | {:error, term()}
  def recv(%Socket{pid: pid}, length, timeout \\ :infinity)
      when is_integer(length) and length >= 0 and
             (timeout == :infinity or (is_integer(timeout) and timeout >= 0)) do
    Connection.recv(pid, length, timeout)
  end

  @doc """
  Sends data on the socket. Any process may call it.

  It returns once all of `data` is encrypted and queued for the wire, which
  happens only while less than 512 KiB of ciphertext is waiting to be sent,
  so a peer that stops reading holds `send/2` back instead of filling memory.
  Concurrent sends are served in the order they arrive, and one send's bytes
  never mix with another's. Receiving goes on while a send waits.

  Errors:

    * `:timeout` - the send could not progress within `send_timeout` (see
      `setopts/2`). Part of `data` may have been sent. With
      `send_timeout_close: true` the connection is then closed.
    * `:closed` - the connection has ended, or writing failed earlier.
    * a reason from the socket, if writing failed while the send waited.
  """
  @spec send(Socket.t(), iodata()) :: :ok | {:error, term()}
  def send(%Socket{pid: pid}, data) when is_binary(data) or is_list(data) do
    Connection.send_data(pid, IO.iodata_to_binary(data))
  end

  @doc """
  Ends one or both directions. Any process may call it.

    * `:write` - sends `close_notify` after every send that arrived first,
      then shuts down the TCP write side once it has gone out. Receiving goes
      on; later sends return `{:error, :write_closed}`. Once the peer's
      `close_notify` arrives too, `recv/3` reports `{:error, :closed}`.
    * `:read` - drops further input; `recv/3` then reports
      `{:error, :closed}`.
    * `:read_write` - both.

  The connection stays until `close/1` or the owner's exit.
  """
  @spec shutdown(Socket.t(), :read | :write | :read_write) :: :ok | {:error, :closed}
  def shutdown(%Socket{pid: pid}, how) when how in [:read, :write, :read_write],
    do: Connection.shutdown(pid, how)

  @doc """
  Closes the connection. Any process may call it.

  It accepts no more data and answers waiting calls with `{:error, :closed}`,
  sends what is already queued and then `close_notify` (unless the write side
  is already shut down), and closes the TCP socket. It returns within the
  configuration's `close_timeout`: if the peer does not read, what is still
  queued is dropped and the connection is reset.
  """
  @spec close(Socket.t()) :: :ok
  def close(%Socket{pid: pid}) do
    case Connection.close(pid) do
      :ok -> :ok
      {:error, :closed} -> :ok
    end
  end

  @doc """
  Sets socket options. Any process may call it.

    * `active` - `false` (the default), `true`, `:once`, or a count from
      -32,768 to 32,767 that adds to the current one; at 0 or less the socket
      becomes passive and the owner receives `{:teals_passive, socket}`. See
      the module documentation for the messages.
    * `send_timeout` - milliseconds a `send/2` may go without progress before
      it returns `{:error, :timeout}`, or `:infinity` (the default). Applies
      to sends that start afterwards.
    * `send_timeout_close` - whether such a timeout closes the connection.
      Default `false`.
    * `half_close` - `true` (the default) keeps writing open after the
      peer's `close_notify`. With `false` the peer's `close_notify` ends the
      connection, as on OTP's `:ssl`: after the data before it, the owner
      gets `{:teals_closed, socket}` or `{:error, :closed}`, `close_notify`
      goes back after the sends already waiting, and later sends return
      `{:error, :closed}`. Set after read EOF, it takes effect at once: the
      next arm or `recv/3` reports the connection closed.
    * `buffer` - the most plaintext, in bytes, in one active-mode
      `{:teals, socket, data}` message. Default and limit 64 KiB; a larger
      value means 64 KiB. Passive `recv/3` is unaffected.

  Any other option, or an invalid value, returns `{:error, :einval}` and sets
  nothing.
  """
  @spec setopts(Socket.t(), keyword()) :: :ok | {:error, :einval | :closed}
  def setopts(%Socket{pid: pid}, opts) when is_list(opts), do: Connection.setopts(pid, opts)

  @doc """
  Makes `pid` the socket's owner. Only the owner may call it.

  Active-mode messages for the socket already in the caller's mailbox move to
  the new owner, in order and ahead of any later message.

  Returns `:ok`, or `{:error, reason}` where `reason` is `:not_owner`,
  `:closed`, or `:ealready` while an earlier handover is unfinished.
  """
  @spec controlling_process(Socket.t(), pid()) :: :ok | {:error, term()}
  def controlling_process(%Socket{pid: pid} = socket, owner) when is_pid(owner) do
    case Connection.controlling_process(pid, owner) do
      :ok ->
        messages = take_messages(socket, [])

        # If the connection ended meanwhile, pass them on directly.
        with {:error, _} = error <- Connection.release(pid, messages) do
          Enum.each(messages, &Kernel.send(owner, &1))
          error
        end

      :same ->
        :ok

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp take_messages(socket, acc) do
    tags = Socket.message_tags(socket)
    take_messages(socket, tags, acc)
  end

  defp take_messages(socket, tags, acc) do
    receive do
      {tag, ^socket, _} = message when tag in [tags.data, tags.error] ->
        take_messages(socket, tags, [message | acc])

      {tag, ^socket} = message when tag in [tags.read_closed, tags.closed, tags.passive] ->
        take_messages(socket, tags, [message | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  @doc """
  The client's certificate in DER, or `{:error, :no_peercert}` if it sent none.
  """
  @spec peercert(Socket.t()) :: {:ok, binary()} | {:error, :no_peercert | :closed}
  def peercert(%Socket{pid: pid}), do: Connection.peercert(pid)

  @doc """
  The protocol chosen by ALPN, or `{:error, :protocol_not_negotiated}`.
  """
  @spec negotiated_protocol(Socket.t()) ::
          {:ok, binary()} | {:error, :protocol_not_negotiated | :closed}
  def negotiated_protocol(%Socket{pid: pid}), do: Connection.negotiated_protocol(pid)

  @doc "The peer's address and port. Any process may call it."
  @spec peername(Socket.t()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def peername(%Socket{tcp: tcp}), do: :inet.peername(tcp)

  @doc "The local address and port. Any process may call it."
  @spec sockname(Socket.t()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def sockname(%Socket{tcp: tcp}), do: :inet.sockname(tcp)

  defp known(opts) do
    case Enum.find(opts, &(not match?({key, _} when key in @options, &1))) do
      nil -> :ok
      {key, _} when is_atom(key) -> {:error, {:unknown_option, key}}
      _ -> {:error, {:invalid_option, :options}}
    end
  end

  defp verify(opts) do
    case Keyword.get(opts, :verify, :none) do
      mode when mode in @verify_modes -> {:ok, mode}
      _ -> {:error, {:invalid_option, :verify}}
    end
  end

  defp alpn(opts) do
    alpn = Keyword.get(opts, :alpn, [])

    if is_list(alpn) and Enum.all?(alpn, &(is_binary(&1) and byte_size(&1) in 1..255)) do
      {:ok, alpn}
    else
      {:error, {:invalid_option, :alpn}}
    end
  end

  defp close_timeout(opts) do
    case Keyword.get(opts, :close_timeout, 1_000) do
      timeout when is_integer(timeout) and timeout > 0 -> {:ok, timeout}
      _ -> {:error, {:invalid_option, :close_timeout}}
    end
  end

  defp cacerts(opts, verify) when verify in [:optional, :required],
    do: pem(opts, :cacertfile, :cacerts, :required)

  defp cacerts(opts, _verify) do
    case Enum.find([:cacertfile, :cacerts], &Keyword.has_key?(opts, &1)) do
      nil -> {:ok, nil}
      key -> {:error, {:unexpected_option, key}}
    end
  end

  # PEM from a file option or a binary option, exactly one of the two.
  defp pem(opts, file_key, pem_key, :required) do
    case {Keyword.fetch(opts, file_key), Keyword.fetch(opts, pem_key)} do
      {{:ok, _}, {:ok, _}} ->
        {:error, {:conflicting_options, [file_key, pem_key]}}

      {:error, :error} ->
        {:error, {:missing_option, file_key}}

      {{:ok, path}, :error} when is_binary(path) ->
        case File.read(path) do
          {:ok, pem} -> {:ok, pem}
          {:error, reason} -> {:error, {:file, file_key, reason}}
        end

      {:error, {:ok, pem}} when is_binary(pem) ->
        {:ok, pem}

      {{:ok, _}, :error} ->
        {:error, {:invalid_option, file_key}}

      {:error, {:ok, _}} ->
        {:error, {:invalid_option, pem_key}}
    end
  end
end
