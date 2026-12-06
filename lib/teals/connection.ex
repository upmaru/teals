defmodule Teals.Connection do
  @moduledoc false
  # One TLS connection. This process owns the TCP socket and makes every NIF
  # call, which fixes the order of the ciphertext; a linked writer process
  # (Teals.Writer) does the blocking sends, so this process never blocks on
  # the socket.
  #
  # TCP is read only during the handshake, while a passive recv waits and
  # while the owner is in active mode, one `active: :once` read at a time, and
  # fed to the NIF in chunks of at most 64 KiB; a recv with timeout 0 reads
  # what has already arrived instead. Plaintext that arrives beyond what a
  # recv asked for, or while the owner is passive, stays in the buffer. An
  # active owner gets it in messages of at most 64 KiB, or the smaller
  # `buffer` option, then the end of reading.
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
    # The owner's monitor.
    :monitor,
    :config,
    :tcp,
    :conn,
    :writer,
    :socket,
    :notifications,
    :tags,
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
    send_timeout_close: false,
    # With false, the peer's close_notify ends the connection: it is reported
    # as closed and the write side closes after the sends already waiting.
    half_close: true,
    # false, true, :once or the messages left before passive.
    active: false,
    # The most plaintext in one active-mode message: the `buffer` option,
    # capped at 64 KiB.
    message_size: @chunk,
    # Whether the end of reading, other than read EOF, was reported to an
    # active owner; it is reported once.
    reported: false,
    # Why reading failed, once the TLS connection has ended with plaintext
    # still buffered for the owner; the process ends when it has all gone.
    failed: nil,
    # {old owner, its monitor} while controlling_process moves the old
    # owner's messages; nothing is sent to the owner meanwhile but what is
    # held, newest first.
    holding: nil,
    held: []
  ]

  ## API, called through Teals

  @spec start(pid(), Teals.Config.t(), :teals | :ssl) :: GenServer.on_start()
  def start(owner, config, notifications),
    do: GenServer.start(__MODULE__, {owner, config, notifications})

  def handshake(pid, tcp, timeout), do: call(pid, {:handshake, tcp, timeout})
  def recv(pid, length, timeout), do: call(pid, {:recv, length, timeout})
  def send_data(pid, data), do: call(pid, {:send, data})
  def setopts(pid, opts), do: call(pid, {:setopts, opts})
  def getopts(pid, names), do: call(pid, {:getopts, names})
  def controlling_process(pid, owner), do: call(pid, {:controlling_process, owner})
  def release(pid, messages), do: call(pid, {:release, messages})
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
  def init({owner, config, notifications}) do
    # The writer is linked; its exit arrives as a message.
    Process.flag(:trap_exit, true)

    {:ok,
     %__MODULE__{
       owner: owner,
       monitor: Process.monitor(owner),
       config: config,
       notifications: notifications,
       half_close: notifications == :teals
     }}
  end

  @impl true
  def handle_call({:handshake, tcp, timeout}, from, %{phase: :new} = state) do
    opts = [:binary, packet: :raw, active: :once, exit_on_close: false]

    with :ok <- :inet.setopts(tcp, opts),
         {:ok, conn} <- Native.connection_new(state.config.handle) do
      socket = %Socket{pid: self(), tcp: tcp, notifications: state.notifications}

      state = %{
        state
        | tcp: tcp,
          conn: conn,
          writer: Writer.start_link(tcp),
          socket: socket,
          tags: Socket.message_tags(socket),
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

  def handle_call({:recv, _length, _timeout}, _from, %{active: active} = state)
      when active != false do
    {:reply, {:error, :einval}, state}
  end

  def handle_call({:recv, _length, _timeout}, _from, %{recv: {_, _, _}} = state) do
    {:reply, {:error, :ealready}, state}
  end

  def handle_call({:recv, length, timeout}, from, state) do
    case take(state, length) do
      {:reply, reply, state} ->
        {:reply, reply, drained(state)}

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
    do: {:reply, {:error, write_error(state)}, state}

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

  def handle_call(:close, _from, state), do: {:stop, :normal, :ok, closing(state)}

  # Options apply together or not at all; then an active owner gets what is
  # waiting.
  def handle_call({:setopts, opts}, _from, state) do
    case Enum.reduce_while(opts, {:ok, state}, &setopt/2) do
      {:ok, %{active: n} = state} when is_integer(n) and n <= 0 ->
        {:reply, :ok, serve(passive(end_without_half_close(state)))}

      {:ok, state} ->
        {:reply, :ok, serve(end_without_half_close(state))}

      :error ->
        {:reply, {:error, :einval}, state}
    end
  end

  def handle_call({:getopts, names}, _from, state) do
    logical = [
      active: state.active,
      mode: :binary,
      packet: 0,
      buffer: state.message_size,
      send_timeout: state.send_timeout,
      send_timeout_close: state.send_timeout_close
    ]

    {:reply, getopts(names, logical, state.socket.tcp, []), state}
  end

  # The owner hands the socket over in two calls. This one makes `owner` the
  # owner and holds its messages; the old owner then takes the socket's
  # messages from its mailbox and passes them back with :release, and this
  # process sends them on before anything newer, so they stay in order.
  def handle_call({:controlling_process, _owner}, {pid, _}, %{owner: owner} = state)
      when pid != owner do
    {:reply, {:error, :not_owner}, state}
  end

  def handle_call({:controlling_process, owner}, _from, %{owner: owner} = state),
    do: {:reply, :same, state}

  def handle_call({:controlling_process, _owner}, _from, %{holding: {_, _}} = state),
    do: {:reply, {:error, :ealready}, state}

  def handle_call({:controlling_process, owner}, _from, state) do
    state = %{
      state
      | owner: owner,
        monitor: Process.monitor(owner),
        holding: {state.owner, state.monitor}
    }

    {:reply, :ok, state}
  end

  def handle_call({:release, messages}, {pid, _}, %{holding: {pid, _}} = state),
    do: {:reply, :ok, hand_over(state, messages)}

  def handle_call({:release, _messages}, _from, state),
    do: {:reply, {:error, :not_owner}, state}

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
      {:ok, state} -> {:noreply, progress(end_without_half_close(state))}
      {:error, reason, state} -> fail_read(state, reason)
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

  # A Bandit owner's pending mailbox messages precede a fatal alert.
  def handle_info(:drained, %{notifications: :ssl, holding: {_, _}} = state),
    do: {:noreply, state}

  # A failed connection's plaintext has all gone to the owner.
  def handle_info(:drained, %{failed: reason, buffer: <<>>} = state) when reason != nil do
    report_failure(state, reason)
    {:stop, :normal, state}
  end

  # Nothing waits any more: reading stops, unless another process made the
  # socket active while the recv waited, and then the owner gets the rest as
  # messages. A delivery already on its way is kept for the next recv.
  def handle_info({:recv_timeout, ref}, %{recv: {from, _, {ref, _}}} = state) do
    GenServer.reply(from, {:error, :timeout})
    {:noreply, serve(%{state | recv: nil})}
  end

  def handle_info({:send_timeout, token}, state) do
    case take_send(state.sends, token) do
      nil ->
        {:noreply, state}

      {{from, _data, _timer}, sends} ->
        GenServer.reply(from, {:error, :timeout})
        state = %{state | sends: sends}

        # As :gen_tcp does, close at once: the peer is not reading.
        if state.send_timeout_close do
          report_failure(state, :timeout)
          {:stop, :normal, close_socket(reply_waiting(state, {:error, :closed}))}
        else
          {:noreply, pump(state)}
        end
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

  # The owner is gone: close as close/1 does.
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{monitor: ref} = state),
    do: {:stop, :normal, closing(state)}

  # The old owner died while handing the socket over: its messages are lost
  # with it, and the new owner gets what follows.
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{holding: {_, ref}} = state),
    do: {:noreply, hand_over(state, [])}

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

      {:error, reason, plaintext, ciphertext} ->
        {:error, reason, %{write(state, ciphertext) | buffer: state.buffer <> plaintext}}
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

  # A waiting recv first, else an active owner.
  defp serve(%{recv: nil} = state), do: drained(idle(deliver(state)))

  # Another process may have made the socket active while the recv waited:
  # once the recv is answered, the owner gets the rest as messages.
  defp serve(%{recv: {from, length, {_ref, timer}}} = state) do
    case take(state, length) do
      {:reply, reply, state} ->
        cancel(timer)
        GenServer.reply(from, reply)
        drained(deliver(%{state | recv: nil}))

      :wait ->
        arm(state)
    end
  end

  # A recv with timeout 0 reads, as :gen_tcp.recv/3 does, what has already
  # arrived, until it can answer; when nothing more has arrived it times out.
  defp poll(%{recv: {_from, length, _timer}} = state) do
    case take(state, length) do
      {:reply, reply, state} ->
        {:reply, reply, drained(%{state | recv: nil})}

      :wait ->
        case read_now(state) do
          {:ok, state} -> poll(end_without_half_close(state))
          :empty -> {:reply, {:error, :timeout}, %{state | recv: nil}}
          {:error, reason, state} -> fail_read(state, reason)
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
  # Both directions have ended (without half-close, the peer's close_notify
  # has closed writing too).
  defp read_error(%{read: :read_closed, write: write}) when write != :open, do: :closed
  defp read_error(%{read: read}), do: read

  # Without half-close, the peer's close_notify, whenever it came, closes the
  # write side after the sends already waiting, as shutdown(:write) does.
  defp end_without_half_close(%{half_close: false, read: :read_closed, write: :open} = state) do
    sends = :queue.in({:shutdown, nil}, state.sends)
    pump(%{state | sends: sends, write: :closing})
  end

  defp end_without_half_close(state), do: state

  # Why a send is refused once writing has ended.
  defp write_error(%{half_close: false, read: :read_closed}), do: :closed
  defp write_error(_state), do: :write_closed

  # shutdown(:read): reading stops, input already read is dropped, and recv
  # reports :closed. TCP's own read side stays open: shutting it down makes
  # some kernels reset the connection when the peer sends, which would end
  # writing too.
  defp shut_read(%{read: :closed} = state), do: state
  defp shut_read(state), do: serve(%{state | read: :closed, buffer: <<>>})

  # Active mode: buffered plaintext goes to the owner, then the end of
  # reading, and TCP is read while the owner wants more.
  defp deliver(%{active: false} = state), do: state
  defp deliver(%{holding: {_, _}} = state), do: state
  defp deliver(%{buffer: <<>>, read: :open} = state), do: arm(state)
  defp deliver(%{buffer: <<>>} = state), do: report_end(state)

  defp deliver(%{buffer: buffer, message_size: size} = state) do
    {data, rest} =
      case buffer do
        <<data::binary-size(size), rest::binary>> -> {data, rest}
        data -> {data, <<>>}
      end

    send(state.owner, {state.tags.data, state.socket, data})
    deliver(count(%{state | buffer: rest}))
  end

  defp count(%{active: :once} = state), do: %{state | active: false}
  defp count(%{active: 1} = state), do: passive(state)
  defp count(%{active: n} = state) when is_integer(n), do: %{state | active: n - 1}
  defp count(state), do: state

  defp passive(state),
    do: notify(%{state | active: false}, {state.tags.passive, state.socket})

  # When nothing wants data, TCP is not read: a pending `active: :once` read
  # would hold back the peer and make a later polling recv fail with :einval.
  defp idle(%{active: false, recv: nil, phase: :open} = state), do: disarm(state)
  defp idle(state), do: state

  # The end of reading disarms the socket, without a passive message. Read
  # EOF is reported again on every arm while writing is open; any other end
  # is reported once, and a later recv returns it.
  defp report_end(%{reported: true} = state), do: %{state | active: false}

  defp report_end(state) do
    state = %{state | active: false}

    case read_error(state) do
      :read_closed -> notify(state, {state.tags.read_closed, state.socket})
      :closed -> notify(%{state | reported: true}, {state.tags.closed, state.socket})
      reason -> notify(%{state | reported: true}, {state.tags.error, state.socket, reason})
    end
  end

  defp notify(%{holding: nil} = state, message) do
    send(state.owner, message)
    state
  end

  defp notify(state, message), do: %{state | held: [message | state.held]}

  # The old owner's messages, then those held meanwhile, then what is waiting.
  defp hand_over(%{holding: {_old, monitor}} = state, messages) do
    Process.demonitor(monitor, [:flush])
    Enum.each(messages ++ Enum.reverse(state.held), &send(state.owner, &1))
    serve(%{state | holding: nil, held: []})
  end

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
        if from, do: GenServer.reply(from, :ok)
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
        {:shutdown, nil} ->
          :ok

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

  defp getopts([], _logical, _tcp, acc), do: {:ok, Enum.reverse(acc)}

  defp getopts([name | names], logical, tcp, acc) do
    case List.keyfind(logical, name, 0) do
      {^name, _} = option ->
        getopts(names, logical, tcp, [option | acc])

      nil ->
        with {:ok, options} <- :inet.getopts(tcp, [name]) do
          getopts(names, logical, tcp, Enum.reverse(options, acc))
        end
    end
  end

  defp setopt({:active, active}, {:ok, state}) when is_boolean(active) or active == :once,
    do: {:cont, {:ok, %{state | active: active}}}

  # As :inet does, a count adds to the one set, and passive comes at 0 or less.
  defp setopt({:active, n}, {:ok, state}) when is_integer(n) and n in -32_768..32_767 do
    current = if is_integer(state.active), do: state.active, else: 0
    {:cont, {:ok, %{state | active: current + n}}}
  end

  defp setopt({:send_timeout, timeout}, {:ok, state})
       when timeout == :infinity or (is_integer(timeout) and timeout >= 0),
       do: {:cont, {:ok, %{state | send_timeout: timeout}}}

  defp setopt({:send_timeout_close, close}, {:ok, state}) when is_boolean(close),
    do: {:cont, {:ok, %{state | send_timeout_close: close}}}

  defp setopt({:half_close, half_close}, {:ok, state}) when is_boolean(half_close),
    do: {:cont, {:ok, %{state | half_close: half_close}}}

  # On :inet it sizes the driver's reads; here it caps the data in one message.
  defp setopt({:buffer, size}, {:ok, state}) when is_integer(size) and size > 0,
    do: {:cont, {:ok, %{state | message_size: min(size, @chunk)}}}

  defp setopt(_opt, _acc), do: {:halt, :error}

  # Accepts nothing more, gives the writer until close_timeout to send what is
  # queued and close_notify, then closes the socket.
  defp closing(%{phase: :new} = state), do: state

  defp closing(state) do
    state = reply_waiting(state, {:error, :closed})

    state =
      if state.phase == :open and state.write in [:open, :closing],
        do: shut_write(state),
        else: state

    close_socket(flush(state, now() + state.config.close_timeout))
  end

  # Input that fails after the handshake: the data of the records before it
  # goes, as at the end of reading, to a waiting recv or an active owner, with
  # the failure after it. What they do not take yet stays: the TLS connection
  # ends now, as fail/2 ends it, but the process keeps the plaintext for later
  # recv calls or active messages, and reports the failure and ends once it
  # has all gone (drained/1).
  defp fail_read(%{phase: :open, handshake: nil} = state, reason) do
    case serve(%{state | read: {:error, reason}}) do
      %{buffer: <<>>} = state ->
        fail(state, reason)

      state ->
        {:noreply, fail_after_delivery(state, reason)}
    end
  end

  defp fail_read(state, reason), do: fail(state, reason)

  defp fail_after_delivery(state, reason) do
    state = reply_waiting(state, {:error, reason})
    state = close_socket(flush(state, now() + state.config.close_timeout))
    %{state | failed: reason, write: {:error, reason}, queued: 0, armed: false}
  end

  # Ends a failed connection once its plaintext has all gone; the message
  # lets the reply that took the last of it go first.
  defp drained(%{notifications: :ssl, holding: {_, _}} = state), do: state

  defp drained(%{failed: reason, buffer: <<>>} = state) when reason != nil do
    send(self(), :drained)
    state
  end

  defp drained(state), do: state

  # A failure ends the connection: the owner is told, whoever waits gets the
  # reason, the writer has until close_timeout to send what is queued (such as
  # the alert), and the socket closes.

  defp fail(%{notifications: :ssl, holding: {_, _}} = state, reason) do
    {:noreply, fail_after_delivery(%{state | read: {:error, reason}}, reason)}
  end

  defp fail(state, reason) do
    report_failure(state, reason)
    state = reply_waiting(state, {:error, reason})
    deadline = now() + state.config.close_timeout
    state = flush(state, deadline)
    {:stop, :normal, close_socket(state)}
  end

  # After the handshake, in any mode. While the socket is being handed over
  # the new owner is told, ahead of the old owner's messages.
  defp report_failure(%{reported: true}, _reason), do: :ok

  defp report_failure(%{phase: :open, handshake: nil} = state, reason),
    do: send(state.owner, {state.tags.error, state.socket, reason})

  defp report_failure(_state, _reason), do: :ok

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

  defp send_pending?(nil), do: false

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
