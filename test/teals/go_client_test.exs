defmodule Teals.GoClientTest do
  # Interoperability with Go's crypto/tls client (test/go_client): a reply read
  # by a half-closed client, data arriving with close_notify, two-way load, the
  # server closing first, truncation and a peer that closes later. Unlike
  # OTP's client, Go's can send close_notify and keep reading.
  #
  # Each test runs one case of the Go client against a server socket it drives
  # itself; both sides send random data and compare lengths and SHA-256.
  use ExUnit.Case, async: true

  alias Teals.Test.GoClient

  @moduletag :go

  @fixtures Path.expand("../fixtures", __DIR__)
  @identity Path.join([@fixtures, "identity", "ec-p256"])
  @mib 1024 * 1024

  setup_all do
    %{client: GoClient.binary()}
  end

  setup do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    on_exit(fn -> :gen_tcp.close(listen) end)
    %{listen: listen, port: port}
  end

  # Starts a case of the Go client; proceed/1 writes a line to its stdin, and
  # await/1 returns its summary.
  defp go(ctx, name, args, env \\ []) do
    args =
      ["-addr", "127.0.0.1:#{ctx.port}", "-ca", Path.join(@identity, "cert.pem"), "-case", name] ++
        Enum.map(args, &to_string/1)

    Task.async(fn ->
      port =
        Port.open({:spawn_executable, ctx.client}, [
          :binary,
          :exit_status,
          :stderr_to_stdout,
          env: env,
          args: args
        ])

      collect(port, "")
    end)
  end

  defp collect(port, output) do
    receive do
      :proceed ->
        Port.command(port, "\n")
        collect(port, output)

      {^port, {:data, data}} ->
        collect(port, output <> data)

      {^port, {:exit_status, status}} ->
        {status, output}
    after
      40_000 -> {:timeout, output}
    end
  end

  defp proceed(client), do: send(client.pid, :proceed)

  defp await(client) do
    {status, output} = Task.await(client, 45_000)
    assert status == 0, "Go client: #{inspect(status)}\n#{output}"
    output |> String.split("\n", trim: true) |> List.last() |> :json.decode()
  end

  # tcp_opts apply to the accepted socket, before the handshake.
  defp accept(ctx, opts \\ [], tcp_opts \\ []) do
    {:ok, config} =
      Teals.config(
        [certfile: Path.join(@identity, "cert.pem"), keyfile: Path.join(@identity, "key.pem")] ++
          opts
      )

    {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
    :ok = :inet.setopts(tcp, tcp_opts)
    {:ok, socket} = Teals.handshake(tcp, config, 5000)
    socket
  end

  # A count and a SHA-256 of the bytes going one way.
  defp stream, do: {0, :crypto.hash_init(:sha256)}
  defp add({n, hash}, data), do: {n + byte_size(data), :crypto.hash_update(hash, data)}
  defp digest({n, hash}), do: {n, Base.encode16(:crypto.hash_final(hash), case: :lower)}

  # Sends size random bytes in 1 MiB sends.
  defp send_random(socket, size, acc \\ stream())

  defp send_random(_socket, 0, acc), do: digest(acc)

  defp send_random(socket, size, acc) do
    data = :crypto.strong_rand_bytes(min(size, @mib))
    assert Teals.send(socket, data) == :ok
    send_random(socket, size - byte_size(data), add(acc, data))
  end

  # Passive reads until an error, which it returns with the digest.
  defp recv_to_end(socket, acc \\ stream()) do
    case Teals.recv(socket, 0, 10_000) do
      {:ok, data} -> recv_to_end(socket, add(acc, data))
      {:error, reason} -> {digest(acc), reason}
    end
  end

  # Active reads until the socket's first message that is not data.
  defp active_to_end(socket, acc \\ stream()) do
    receive do
      {:teals, ^socket, data} -> active_to_end(socket, add(acc, data))
      {_tag, ^socket} = message -> {digest(acc), message}
      {_tag, ^socket, _reason} = message -> {digest(acc), message}
    after
      10_000 -> {digest(acc), :timeout}
    end
  end

  defp sent(result), do: {result["sent"], result["sent_sha256"]}
  defp received(result), do: {result["received"], result["received_sha256"]}

  for {setting, group} <- [{false, "X25519MLKEM768"}, {~c"tlsmlkem=0", "X25519"}] do
    test "negotiates #{group} and replies after the client's close_notify", ctx do
      client = go(ctx, "reply", [], [{~c"GODEBUG", unquote(setting)}])
      socket = accept(ctx)

      assert {_, :read_closed} = recv_to_end(socket)
      reply = send_random(socket, 16)
      assert Teals.shutdown(socket, :write) == :ok

      result = await(client)
      assert result["curve_id"] == unquote(group)
      assert result["end"] == "close_notify+fin"
      assert received(result) == reply
    end
  end

  describe "reply after the peer's close_notify" do
    test "the half-closed client reads all of an 8 MiB reply", ctx do
      client = go(ctx, "reply", ["-send", 5])
      socket = accept(ctx)

      {request, :read_closed} = recv_to_end(socket)
      reply = send_random(socket, 8 * @mib)
      assert Teals.shutdown(socket, :write) == :ok

      result = await(client)
      assert sent(result) == request
      assert request |> elem(0) == 5
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
      assert Teals.recv(socket, 0, 5000) == {:error, :closed}
    end

    test "after the client's TCP FIN as well", ctx do
      client = go(ctx, "reply", ["-send", @mib, "-fin"])
      socket = accept(ctx)

      {request, :read_closed} = recv_to_end(socket)
      # The FIN follows close_notify; reading still reports read EOF, and
      # sending still works.
      Process.sleep(100)
      assert Teals.recv(socket, 0, 1000) == {:error, :read_closed}
      reply = send_random(socket, 4 * @mib)
      assert Teals.shutdown(socket, :write) == :ok

      result = await(client)
      assert sent(result) == request
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
    end
  end

  describe "data before close_notify" do
    test "5 B and close_notify in one TCP write, passive", ctx do
      client = go(ctx, "together", ["-send", 5])
      socket = accept(ctx)

      assert {{5, _} = request, :read_closed} = recv_to_end(socket)
      reply = send_random(socket, 5)
      assert Teals.shutdown(socket, :write) == :ok

      result = await(client)
      assert sent(result) == request
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
    end

    test "8 MiB and close_notify in one TCP write, active", ctx do
      client = go(ctx, "together", ["-send", 8 * @mib])
      socket = accept(ctx)

      :ok = Teals.setopts(socket, active: true)
      assert {request, {:teals_read_closed, ^socket}} = active_to_end(socket)
      refute_receive {_tag, ^socket}, 100
      refute_received {_tag, ^socket, _}
      assert Teals.shutdown(socket, :write) == :ok

      result = await(client)
      assert sent(result) == request
      assert result["end"] == "close_notify+fin"
    end
  end

  describe "half_close: false" do
    # OTP's client reads nothing after its own close_notify; Go's does.
    test "a waiting send reaches the half-closed client before our close_notify", ctx do
      client = go(ctx, "reply", ["-send", 5, "-wait"])
      socket = accept(ctx)
      :ok = Teals.setopts(socket, half_close: false)

      # The client sends its request and close_notify only once the option is
      # set and our send waits, and reads nothing until told to, so our
      # close_notify queues behind that send.
      data = :crypto.strong_rand_bytes(16 * @mib)
      sender = Task.async(fn -> Teals.send(socket, data) end)
      wait_for_sends(socket, 1)
      proceed(client)
      assert {request, :closed} = recv_to_end(socket)
      assert [{_, _, _}, {:shutdown, nil}] = :queue.to_list(:sys.get_state(socket.pid).sends)
      assert Teals.send(socket, "late") == {:error, :closed}

      proceed(client)
      assert Task.await(sender, 10_000) == :ok

      result = await(client)
      assert sent(result) == request
      assert received(result) == digest(add(stream(), data))
      assert result["end"] == "close_notify+fin"
    end
  end

  describe "two-way load" do
    # The owner reads while another process sends, then shuts down writing.
    # Which side finishes first varies, so reading ends with read EOF or, if
    # the server finished first, with the connection closed.
    test "32 MiB each way, passive", ctx do
      client = go(ctx, "load", ["-send", 32 * @mib])
      socket = accept(ctx)

      sender =
        Task.async(fn ->
          reply = send_random(socket, 32 * @mib)
          :ok = Teals.shutdown(socket, :write)
          reply
        end)

      assert {request, reason} = recv_to_end(socket)
      assert reason in [:read_closed, :closed]
      reply = Task.await(sender, 30_000)

      result = await(client)
      assert sent(result) == request
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
      assert Teals.recv(socket, 0, 5000) == {:error, :closed}
    end

    test "32 MiB each way, active", ctx do
      client = go(ctx, "load", ["-send", 32 * @mib])
      socket = accept(ctx)
      :ok = Teals.setopts(socket, active: true)

      sender =
        Task.async(fn ->
          reply = send_random(socket, 32 * @mib)
          :ok = Teals.shutdown(socket, :write)
          reply
        end)

      assert {request, message} = active_to_end(socket)
      assert message in [{:teals_read_closed, socket}, {:teals_closed, socket}]
      reply = Task.await(sender, 30_000)

      result = await(client)
      assert sent(result) == request
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
    end
  end

  describe "server closes first" do
    test "the client reads EOF while sending, then sends more and closes", ctx do
      client = go(ctx, "reverse", ["-send", 8 * @mib, "-after", @mib, "-delay", "200ms"])
      socket = accept(ctx)

      reply = send_random(socket, @mib)
      assert Teals.shutdown(socket, :write) == :ok
      assert Teals.send(socket, "late") == {:error, :write_closed}

      # The client sends its last 1 MiB only after reading our close_notify.
      assert {request, :closed} = recv_to_end(socket)

      result = await(client)
      assert sent(result) == request
      assert request |> elem(0) == 9 * @mib
      assert received(result) == reply
      assert result["end"] == "close_notify+fin"
    end
  end

  describe "truncation" do
    test "a FIN without close_notify at a record boundary, passive", ctx do
      client = go(ctx, "truncate", ["-send", 100_000])
      socket = accept(ctx)

      assert {request, :truncated} = recv_to_end(socket)
      assert Teals.close(socket) == :ok

      assert sent(await(client)) == request
    end

    test "a FIN inside a record, active", ctx do
      client = go(ctx, "truncate", ["-send", 100_000, "-cut", 10])
      socket = accept(ctx)

      :ok = Teals.setopts(socket, active: true)
      assert {request, {:teals_error, ^socket, :truncated}} = active_to_end(socket)
      assert Teals.close(socket) == :ok

      # The cut record is not delivered.
      assert sent(await(client)) == request
    end
  end

  describe "later peer close" do
    # After its close_notify the client reads part of the reply, then closes
    # TCP with the rest unread. Sending fails instead of hanging, and the
    # connection is then closed both ways.
    test "sending fails once the half-closed client goes", ctx do
      client = go(ctx, "abandon", ["-send", 5, "-read", @mib])
      socket = accept(ctx)

      {_request, :read_closed} = recv_to_end(socket)
      first = :crypto.strong_rand_bytes(@mib)
      assert Teals.send(socket, first) == :ok

      result = await(client)
      assert received(result) == digest(add(stream(), first))
      assert result["end"] == "abandoned"

      sender = Task.async(fn -> send_until_error(socket) end)

      result = Task.yield(sender, 10_000) || Task.shutdown(sender, :brutal_kill)
      assert result, "sending did not fail within 10 s"
      assert {:ok, {:error, reason}} = result
      assert reason in [:econnreset, :epipe, :closed, :enotconn]
      assert Teals.send(socket, "late") == {:error, :closed}
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
    end
  end

  describe "corrupted records" do
    # The records before the broken one are delivered, even when they arrive
    # in the same TCP read; the broken one fails the connection, the client
    # receives the alert and the owner is told once.
    # For a length over the limit or an unknown content type rustls sends
    # decode_error, where RFC 8446 names record_overflow and unexpected_message.
    for {kind, alert} <- [
          {"tag", "bad record MAC"},
          {"length", "error decoding message"},
          {"type", "error decoding message"}
        ] do
      test "a record with a broken #{kind}, passive", ctx do
        client = go(ctx, "corrupt", ["-send", 100_000, "-corrupt", unquote(kind)])
        socket = accept(ctx)

        # A recv answered with the last records ends with the connection
        # gone; one waiting on an empty buffer gets the failure itself.
        assert {request, reason} = recv_to_end(socket)
        assert reason == :closed or match?({:tls, _}, reason)
        assert_receive {:teals_error, ^socket, {:tls, _}}
        result = await(client)
        assert sent(result) == request
        assert result["end"] == "remote error: tls: " <> unquote(alert)
        assert Teals.recv(socket, 0, 1000) == {:error, :closed}
      end
    end

    test "a record with a broken tag, active", ctx do
      client = go(ctx, "corrupt", ["-send", 100_000, "-corrupt", "tag"])
      socket = accept(ctx)

      :ok = Teals.setopts(socket, active: true)
      assert {request, {:teals_error, ^socket, {:tls, _}}} = active_to_end(socket)
      refute_receive {:teals_error, ^socket, _}, 200
      result = await(client)
      assert sent(result) == request
      assert result["end"] == "remote error: tls: bad record MAC"
    end

    # The data and the broken record arrive in one TCP read, more than the
    # owner takes at once: the rest stays for it, then the failure is reported.
    # The inet driver hands over at most `buffer` bytes per read, so the tests
    # raise it, and wait for everything to arrive before reading.
    test "a recv of 1 byte leaves the rest of the data for later", ctx do
      client = go(ctx, "corrupt", ["-send", 1000, "-corrupt", "tag", "-batch"])
      socket = accept(ctx, [], buffer: 64 * 1024)
      proceed(client)
      Process.sleep(200)

      assert {:ok, first} = Teals.recv(socket, 1, 5000)
      # The TLS connection has ended; only the data is left.
      assert Teals.send(socket, "late") == {:error, :closed}
      result = await(client)
      assert result["end"] == "remote error: tls: bad record MAC"
      refute_received {:teals_error, ^socket, _}

      assert {:ok, rest} = Teals.recv(socket, 0, 1000)
      assert sent(result) == digest(add(stream(), first <> rest))
      assert_receive {:teals_error, ^socket, {:tls, _}}
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
    end

    test "active: 1 gets the rest of the data after re-arming", ctx do
      client = go(ctx, "corrupt", ["-send", 200_000, "-corrupt", "tag", "-batch"])
      socket = accept(ctx, [], buffer: @mib)
      proceed(client)
      Process.sleep(200)

      assert {request, {:teals_error, ^socket, {:tls, _}}} = active_counted_to_end(socket)
      refute_receive {:teals_error, ^socket, _}, 200
      result = await(client)
      assert sent(result) == request
      assert result["end"] == "remote error: tls: bad record MAC"
    end
  end

  describe "bytes after the peer's close_notify" do
    # They arrive in the same TCP read as close_notify and are discarded:
    # reading ends at read EOF as usual, and the reply still reaches the client.
    for trail <- ["garbage", "record"] do
      test "#{trail} is ignored", ctx do
        client = go(ctx, "reply", ["-send", @mib, "-trail", unquote(trail)])
        socket = accept(ctx)

        assert {request, :read_closed} = recv_to_end(socket)
        reply = send_random(socket, @mib)
        assert Teals.shutdown(socket, :write) == :ok

        result = await(client)
        assert sent(result) == request
        assert received(result) == reply
        assert result["end"] == "close_notify+fin"
      end
    end
  end

  # Active reads one message at a time, with `active: 1` set again after each
  # passive, until the socket's first message that is not data or passive.
  defp active_counted_to_end(socket, acc \\ stream()) do
    Teals.setopts(socket, active: 1)
    receive_counted(socket, acc)
  end

  defp receive_counted(socket, acc) do
    receive do
      {:teals, ^socket, data} -> receive_counted(socket, add(acc, data))
      {:teals_passive, ^socket} -> active_counted_to_end(socket, acc)
      {_tag, ^socket} = message -> {digest(acc), message}
      {_tag, ^socket, _reason} = message -> {digest(acc), message}
    after
      10_000 -> {digest(acc), :timeout}
    end
  end

  defp send_until_error(socket) do
    case Teals.send(socket, :crypto.strong_rand_bytes(256 * 1024)) do
      :ok -> send_until_error(socket)
      error -> error
    end
  end

  defp wait_for_sends(socket, count, tries \\ 500) do
    cond do
      :queue.len(:sys.get_state(socket.pid).sends) == count -> :ok
      tries == 0 -> flunk("#{count} sends never waited")
      true -> Process.sleep(10) && wait_for_sends(socket, count, tries - 1)
    end
  end
end
