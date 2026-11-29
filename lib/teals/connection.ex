defmodule Teals.Connection do
  @moduledoc false
  # One TLS connection. This process owns the TCP socket and makes every NIF
  # call, which fixes the order of the ciphertext; a linked writer process
  # (Teals.Writer) does the blocking sends, so this process never blocks on
  # the socket.
  #
  # TCP is read only during the handshake and while a passive recv waits, one
  # `active: :once` read at a time, and fed to the NIF in chunks of at most
  # 64 KiB; a recv with timeout 0 reads what has already arrived instead.
  # Plaintext that arrives beyond what a recv asked for stays in the buffer
  # for the next one.
  #
  # A send takes the caller's whole binary. Sends are served in arrival order,
  # each encrypted in 64 KiB chunks while the writer holds less than 512 KiB
  # of ciphertext, and a caller is answered when its last chunk is queued, so
  # one send's bytes never mix with another's and memory stays bounded while
  # the peer is slow. Reading goes on meanwhile.

  use GenServer

  alias Teals.{Native, Socket, Writer}

  @max_input 64 * 1024
  @chunk 64 * 1024
  @mark 512 * 1024

  defstruct [
    :owner,
    :config,
    :tcp,
    :conn,
    :writer,
    :socket,
    :peercert,
    :alpn,
    # :new, then :handshaking, then :open
    phase: :new,
    # {from, timer} while the handshake runs
    handshake: nil,
    # {from, length, timer} while a recv waits
    recv: nil,
    # Plaintext received and not yet returned.
    buffer: <<>>,
    # :open, :read_closed (the peer's close_notify), :truncated (TCP ended
    # without close_notify) or {:error, reason}
    read: :open,
    # Whether an `active: :once` read is pending on the TCP socket.
    armed: false,
    # Ciphertext handed to the writer and not yet sent.
    queued: 0,
    # Waiting sends, oldest first: {from, plaintext not yet encrypted, timer}.
    sends: :queue.new(),
    # :open; :closing once shutdown(:write) waits behind earlier sends;
    # :closed once close_notify is queued; {:error, reason} once the writer
    # failed.
    write: :open,
    send_timeout: :infinity,
    send_timeout_close: false
  ]

  ## API, called through Teals

  @spec start(pid(), Teals.Config.t()) :: GenServer.on_start()
  def start(owner, config), do: GenServer.start(__MODULE__, {owner, config})

  def handshake(pid, tcp, timeout), do: call(pid, {:handshake, tcp, timeout})
  def recv(pid, length, timeout), do: call(pid, {:recv, length, timeout})
  def send_data(pid, data), do: call(pid, {:send, data})
  def setopts(pid, opts), do: call(pid, {:setopts, opts})
  def shutdown(pid, how), do: call(pid, {:shutdown, how})
  def close(pid), do: call(pid, :close)
  def peercert(pid), do: call(pid, :peercert)
  def negotiated_protocol(pid), do: call(pid, :negotiated_protocol)

  # A connection that has ended is reported as closed.
  defp call(pid, request) do
    GenServer.call(pid, request, :infinity)
  catch
    :exit, _ -> {:error, :closed}
  end

  ## Callbacks

  @impl true
  def init({owner, config}) do
    # The writer is linked; its exit arrives as a message.
    Process.flag(:trap_exit, true)
    Process.monitor(owner)
    {:ok, %__MODULE__{owner: owner, config: config}}
  end

  @impl true
  def handle_call({:handshake, tcp, timeout}, from, %{phase: :new} = state) do
    opts = [:binary, packet: :raw, active: :once, exit_on_close: false]

    with :ok <- :inet.setopts(tcp, opts),
         {:ok, conn} <- Native.connection_new(state.config.handle) do
      state = %{
        state
        | tcp: tcp,
          conn: conn,
          writer: Writer.start_link(tcp),
          socket: %Socket{pid: self(), tcp: tcp},
          phase: :handshaking,
          armed: true,
          handshake: {from, timer(timeout, :handshake_timeout)}
      }

      {:noreply, state}
    else
      {:error, reason} ->
        :gen_tcp.close(tcp)
        {:stop, :normal, {:error, reason}, state}
    end
  end

  def handle_call({:recv, _length, _timeout}, {pid, _}, %{owner: owner} = state)
      when pid != owner do
    {:reply, {:error, :not_owner}, state}
  end

  def handle_call({:recv, _length, _timeout}, _from, %{recv: {_, _, _}} = state) do
    {:reply, {:error, :ealready}, state}
  end

  def handle_call({:recv, length, timeout}, from, state) do
    case take(state, length) do
      {:reply, reply, state} ->
        {:reply, reply, state}

      :wait when timeout == 0 ->
        poll(%{state | recv: {from, length, {make_ref(), nil}}})

      :wait ->
        ref = make_ref()
        state = %{state | recv: {from, length, {ref, timer(timeout, {:recv_timeout, ref})}}}
        {:noreply, arm(state)}
    end
  end

  def handle_call({:send, _data}, _from, %{write: {:error, _}} = state),
    do: {:reply, {:error, :closed}, state}

  def handle_call({:send, _data}, _from, %{write: write} = state) when write != :open,
    do: {:reply, {:error, :write_closed}, state}

  def handle_call({:send, <<>>}, _from, state), do: {:reply, :ok, state}

  def handle_call({:send, data}, from, state) do
    sends = :queue.in({from, data, send_timer(state.send_timeout)}, state.sends)
    {:noreply, pump(%{state | sends: sends})}
  end

  def handle_call({:shutdown, :read_write}, from, state) do
    handle_call({:shutdown, :write}, from, shut_read(state))
  end

  def handle_call({:shutdown, :read}, _from, state), do: {:reply, :ok, shut_read(state)}

  # close_notify goes after every send that arrived first; the caller is
  # answered once it is queued.
  def handle_call({:shutdown, :write}, from, %{write: :open} = state) do
    sends = :queue.in({:shutdown, from}, state.sends)
    {:noreply, pump(%{state | sends: sends, write: :closing})}
  end

  # A later caller waits too, until close_notify is queued.
  def handle_call({:shutdown, :write}, from, %{write: :closing} = state) do
    sends = :queue.in({:shutdown, from}, state.sends)
    {:noreply, pump(%{state | sends: sends})}
  end

  def handle_call({:shutdown, :write}, _from, %{write: {:error, _}} = state),
    do: {:reply, {:error, :closed}, state}

  def handle_call({:shutdown, :write}, _from, state), do: {:reply, :ok, state}

  # Accepts nothing more, gives the writer until close_timeout to send what is
  # queued and close_notify, then closes the socket.
  def handle_call(:close, _from, state) do
    state = reply_waiting(state, {:error, :closed})
    state = if state.write in [:open, :closing], do: shut_write(state), else: state
    state = flush(state, now() + state.config.close_timeout)
    {:stop, :normal, :ok, close_socket(state)}
  end

  def handle_call({:setopts, opts}, _from, state) do
    case Enum.reduce_while(opts, {:ok, state}, &setopt/2) do
      {:ok, state} -> {:reply, :ok, state}
      :error -> {:reply, {:error, :einval}, state}
    end
  end

  def handle_call(:peercert, _from, %{peercert: nil} = state),
    do: {:reply, {:error, :no_peercert}, state}

  def handle_call(:peercert, _from, state), do: {:reply, {:ok, state.peercert}, state}

  def handle_call(:negotiated_protocol, _from, %{alpn: nil} = state),
    do: {:reply, {:error, :protocol_not_negotiated}, state}

  def handle_call(:negotiated_protocol, _from, state), do: {:reply, {:ok, state.alpn}, state}

  @impl true
  # Input after shutdown(:read) is dropped.
  def handle_info({:tcp, tcp, _data}, %{tcp: tcp, read: :closed} = state),
    do: {:noreply, %{state | armed: false}}

  def handle_info({:tcp, tcp, data}, %{tcp: tcp} = state) do
    case feed(%{state | armed: false}, data) do
      {:ok, state} -> {:noreply, progress(state)}
      {:error, reason, state} -> fail(state, reason)
    end
  end

  def handle_info({:tcp_closed, tcp}, %{tcp: tcp, phase: :handshaking} = state),
    do: fail(state, :closed)

  # After the peer's close_notify a FIN is orderly and leaves writing open;
  # before it, the stream was cut.
  def handle_info({:tcp_closed, tcp}, %{tcp: tcp} = state) do
    read = if state.read == :open, do: :truncated, else: state.read
    {:noreply, serve(%{state | read: read, armed: false})}
  end

  def handle_info({:tcp_error, tcp, reason}, %{tcp: tcp, phase: :handshaking} = state),
    do: fail(state, reason)

  def handle_info({:tcp_error, tcp, reason}, %{tcp: tcp} = state) do
    read = if state.read == :open, do: {:error, reason}, else: state.read
    {:noreply, serve(%{state | read: read, armed: false})}
  end

  def handle_info(:handshake_timeout, %{phase: :handshaking} = state), do: fail(state, :timeout)

  # Nothing waits any more, so reading stops; a delivery already on its way
  # is kept for the next recv.
  def handle_info({:recv_timeout, ref}, %{recv: {from, _, {ref, _}}} = state) do
    GenServer.reply(from, {:error, :timeout})
    {:noreply, disarm(%{state | recv: nil})}
  end

  def handle_info({:send_timeout, token}, state) do
    case take_send(state.sends, token) do
      nil ->
        {:noreply, state}

      {{from, _data, _timer}, sends} ->
        GenServer.reply(from, {:error, :timeout})
        state = %{state | sends: sends}

        # As :gen_tcp does, close at once: the peer is not reading.
        if state.send_timeout_close,
          do: {:stop, :normal, close_socket(reply_waiting(state, {:error, :closed}))},
          else: {:noreply, pump(state)}
    end
  end

  def handle_info({:written, writer, bytes}, %{writer: writer} = state),
    do: {:noreply, pump(%{state | queued: state.queued - bytes})}

  def handle_info({:write_error, writer, reason}, %{writer: writer, phase: :handshaking} = state),
    do: fail(state, reason)

  # Writing failed (the peer reset, say): waiting sends get the reason, later
  # ones :closed. Reading goes on.
  def handle_info({:write_error, writer, reason}, %{writer: writer} = state) do
    state = reply_sends(state, {:error, reason})
    {:noreply, %{state | write: {:error, reason}}}
  end

  def handle_info({:EXIT, writer, reason}, %{writer: writer} = state) when reason != :normal,
    do: fail(state, {:writer, reason})

  # The owner is gone: close at once, and senders that are not the owner get
  # :closed. (Flushing what was sent comes with the rest of closing.)
  def handle_info({:DOWN, _ref, :process, owner, _reason}, %{owner: owner} = state) do
    {:stop, :normal, close_socket(reply_waiting(state, {:error, :closed}))}
  end

  # Stale timers and a finished writer.
  def handle_info(_message, state), do: {:noreply, state}

  ## Reading

  defp feed(state, data) when byte_size(data) > @max_input do
    <<chunk::binary-size(@max_input), rest::binary>> = data

    with {:ok, state} <- feed_chunk(state, chunk) do
      feed(state, rest)
    end
  end

  defp feed(state, data), do: feed_chunk(state, data)

  defp feed_chunk(state, chunk) do
    result =
      if state.phase == :handshaking,
        do: Native.feed_handshake(state.conn, chunk),
        else: Native.feed(state.conn, chunk)

    case result do
      {:ok, plaintext, ciphertext, tls_state} ->
        state = write(state, ciphertext)

        read =
          if tls_state == :read_closed and state.read == :open, do: :read_closed, else: state.read

        phase = if tls_state == :handshaking, do: :handshaking, else: :open
        {:ok, %{state | buffer: state.buffer <> plaintext, read: read, phase: phase}}

      {:error, reason, ciphertext} ->
        {:error, reason, write(state, ciphertext)}
    end
  end

  # After input: keep reading during the handshake, answer the handshake once
  # it ends, then serve a waiting recv.
  defp progress(%{phase: :handshaking} = state), do: arm(state)

  defp progress(%{handshake: {from, timer}} = state) do
    cancel(timer)

    state = %{
      state
      | handshake: nil,
        peercert: Native.peer_certificate(state.conn),
        alpn: Native.alpn_protocol(state.conn)
    }

    GenServer.reply(from, {:ok, state.socket})
    serve(state)
  end

  defp progress(state), do: serve(state)

  defp serve(%{recv: nil} = state), do: state

  defp serve(%{recv: {from, length, {_ref, timer}}} = state) do
    case take(state, length) do
      {:reply, reply, state} ->
        cancel(timer)
        GenServer.reply(from, reply)
        %{state | recv: nil}

      :wait ->
        arm(state)
    end
  end

  # A recv with timeout 0 reads, as :gen_tcp.recv/3 does, what has already
  # arrived, until it can answer; when nothing more has arrived it times out.
  defp poll(%{recv: {_from, length, _timer}} = state) do
    case take(state, length) do
      {:reply, reply, state} ->
        {:reply, reply, %{state | recv: nil}}

      :wait ->
        case read_now(state) do
          {:ok, state} -> poll(state)
          :empty -> {:reply, {:error, :timeout}, %{state | recv: nil}}
          {:error, reason, state} -> fail(state, reason)
        end
    end
  end

  # Called only while reading is open and no `active: :once` read is pending.
  defp read_now(state) do
    case :gen_tcp.recv(state.tcp, 0, 0) do
      {:ok, data} -> feed(state, data)
      {:error, :timeout} -> :empty
      {:error, :closed} -> {:ok, %{state | read: :truncated}}
      {:error, reason} -> {:ok, %{state | read: {:error, reason}}}
    end
  end

  # What a recv of `length` bytes gets now, or :wait. Length 0 takes all that
  # is buffered. Once reading has ended, a shorter remainder is returned
  # before the reason.
  defp take(%{buffer: buffer} = state, 0) when buffer != <<>>,
    do: {:reply, {:ok, buffer}, %{state | buffer: <<>>}}

  defp take(%{buffer: buffer} = state, length)
       when length > 0 and byte_size(buffer) >= length do
    <<data::binary-size(length), rest::binary>> = buffer
    {:reply, {:ok, data}, %{state | buffer: rest}}
  end

  defp take(%{read: :open}, _length), do: :wait

  defp take(%{buffer: <<>>} = state, _length), do: {:reply, {:error, read_error(state)}, state}

  defp take(%{buffer: buffer} = state, _length),
    do: {:reply, {:ok, buffer}, %{state | buffer: <<>>}}

  defp read_error(%{read: {:error, reason}}), do: reason
  # Both directions have ended.
  defp read_error(%{read: :read_closed, write: write}) when write != :open, do: :closed
  defp read_error(%{read: read}), do: read

  # shutdown(:read): reading stops, input already read is dropped, and recv
  # reports :closed. TCP's own read side stays open: shutting it down makes
  # some kernels reset the connection when the peer sends, which would end
  # writing too.
  defp shut_read(%{read: :closed} = state), do: state
  defp shut_read(state), do: serve(%{state | read: :closed, buffer: <<>>})

  defp arm(%{armed: true} = state), do: state

  defp arm(state) do
    case :inet.setopts(state.tcp, active: :once) do
      :ok -> %{state | armed: true}
      {:error, reason} -> serve(%{state | read: {:error, reason}})
    end
  end

  defp disarm(%{armed: false} = state), do: state

  defp disarm(state) do
    :inet.setopts(state.tcp, active: false)
    %{state | armed: false}
  end

  ## Writing and closing

  defp write(state, <<>>), do: state

  defp write(state, ciphertext) do
    Writer.write(state.writer, ciphertext)
    %{state | queued: state.queued + byte_size(ciphertext)}
  end

  # Encrypts the oldest send's next chunk while the writer is below the mark.
  # Each queued chunk is progress and restarts that send's timer.
  defp pump(%{queued: queued} = state) when queued >= @mark, do: state

  defp pump(state) do
    case :queue.out(state.sends) do
      {:empty, _} ->
        state

      # close_notify goes once; a later shutdown is answered after it.
      {{:value, {:shutdown, from}}, sends} ->
        GenServer.reply(from, :ok)
        state = %{state | sends: sends}
        pump(if state.write == :closed, do: state, else: shut_write(state))

      {{:value, {from, data, timer}}, sends} ->
        cancel_send_timer(timer)
        {chunk, rest} = split(data)

        case Native.encrypt(state.conn, chunk) do
          {:ok, ciphertext} when rest == <<>> ->
            GenServer.reply(from, :ok)
            pump(%{write(state, ciphertext) | sends: sends})

          {:ok, ciphertext} ->
            sends = :queue.in_r({from, rest, restart_send_timer(timer)}, sends)
            pump(%{write(state, ciphertext) | sends: sends})

          {:error, reason} ->
            GenServer.reply(from, {:error, reason})
            pump(%{state | sends: sends})
        end
    end
  end

  defp split(data) when byte_size(data) > @chunk do
    <<chunk::binary-size(@chunk), rest::binary>> = data
    {chunk, rest}
  end

  defp split(data), do: {data, <<>>}

  # A send keeps the send_timeout it started with. A timer carries its own
  # token, so a cancelled timer's message, already delivered, never times out
  # the send that restarted it.
  defp send_timer(:infinity), do: nil

  defp send_timer(timeout) do
    token = make_ref()
    {timeout, token, Process.send_after(self(), {:send_timeout, token}, timeout)}
  end

  defp restart_send_timer(nil), do: nil
  defp restart_send_timer({timeout, _token, _timer}), do: send_timer(timeout)

  defp cancel_send_timer(nil), do: :ok
  defp cancel_send_timer({_timeout, _token, timer}), do: cancel(timer)

  defp take_send(sends, token) do
    {before, rest} = Enum.split_while(:queue.to_list(sends), &(not timed_out?(&1, token)))

    case rest do
      [send | rest] -> {send, :queue.from_list(before ++ rest)}
      [] -> nil
    end
  end

  defp timed_out?({_from, _data, {_timeout, token, _timer}}, token), do: true
  defp timed_out?(_send, _token), do: false

  defp reply_sends(state, reply) do
    for send <- :queue.to_list(state.sends) do
      case send do
        {:shutdown, from} ->
          GenServer.reply(from, reply)

        {from, _data, timer} ->
          cancel_send_timer(timer)
          GenServer.reply(from, reply)
      end
    end

    %{state | sends: :queue.new()}
  end

  # Queues close_notify after everything written so far; the writer shuts
  # down the TCP write side once it has sent it.
  defp shut_write(state) do
    state = write(state, Native.close_write(state.conn))
    Writer.shutdown(state.writer)
    %{state | write: :closed}
  end

  # Answers the handshake, a waiting recv and every waiting send.
  defp reply_waiting(state, reply) do
    case state.handshake do
      {from, timer} ->
        cancel(timer)
        GenServer.reply(from, reply)

      nil ->
        :ok
    end

    case state.recv do
      {from, _length, {_ref, timer}} ->
        cancel(timer)
        GenServer.reply(from, reply)

      nil ->
        :ok
    end

    reply_sends(%{state | handshake: nil, recv: nil}, reply)
  end

  defp setopt({:send_timeout, timeout}, {:ok, state})
       when timeout == :infinity or (is_integer(timeout) and timeout >= 0),
       do: {:cont, {:ok, %{state | send_timeout: timeout}}}

  defp setopt({:send_timeout_close, close}, {:ok, state}) when is_boolean(close),
    do: {:cont, {:ok, %{state | send_timeout_close: close}}}

  defp setopt(_opt, _acc), do: {:halt, :error}

  # A failure ends the connection: whoever waits gets the reason, the writer
  # has until close_timeout to send what is queued (such as the alert), and
  # the socket closes.
  defp fail(state, reason) do
    state = reply_waiting(state, {:error, reason})
    deadline = now() + state.config.close_timeout
    state = flush(state, deadline)
    {:stop, :normal, close_socket(state)}
  end

  # Waits, until the deadline, for the writer to send what is queued and for
  # the port to hand it to the kernel. The kernel delivers the rest after the
  # socket closes.
  defp flush(%{queued: queued} = state, deadline) when queued <= 0,
    do: drain_port(state, deadline)

  defp flush(%{writer: writer} = state, deadline) do
    receive do
      {:written, ^writer, bytes} -> flush(%{state | queued: state.queued - bytes}, deadline)
      {:write_error, ^writer, _reason} -> state
    after
      max(deadline - now(), 0) -> state
    end
  end

  # The port reports no event when its queue empties, so poll.
  defp drain_port(state, deadline) do
    if send_pending?(state.tcp) and now() < deadline do
      Process.sleep(min(10, max(deadline - now(), 0)))
      drain_port(state, deadline)
    else
      state
    end
  end

  defp close_socket(state) do
    if state.writer do
      Process.unlink(state.writer)
      Process.exit(state.writer, :kill)
    end

    if state.tcp do
      # :gen_tcp.close waits for unsent data to drain, for as long as the peer
      # keeps taking some. Ciphertext still queued here is abandoned, so close
      # at once instead, which resets the connection.
      if state.queued > 0 or send_pending?(state.tcp),
        do: :inet.setopts(state.tcp, linger: {true, 0})

      :gen_tcp.close(state.tcp)
    end

    %{state | tcp: nil, writer: nil}
  end

  defp send_pending?(tcp) do
    match?({:ok, [send_pend: pending]} when pending > 0, :inet.getstat(tcp, [:send_pend]))
  end

  ## Timers

  defp timer(:infinity, _message), do: nil
  defp timer(timeout, message), do: Process.send_after(self(), message, timeout)

  defp cancel(nil), do: :ok
  defp cancel(timer), do: Process.cancel_timer(timer)

  defp now, do: System.monotonic_time(:millisecond)
end
