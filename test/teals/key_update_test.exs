defmodule Teals.KeyUpdateTest do
  # TLS 1.3 key updates from OTP's client, through the connection process.
  # OTP's client updates its own keys (`update_keys(socket, :write)`) or asks
  # the server to update its keys too (`:read_write`); rustls answers with the
  # next record it sends.
  #
  # Key updates around half-close are in the teals_core tests, with a rustls
  # client: Go's client cannot start a key update, OTP's reads nothing after
  # its own close_notify, and OTP's ends the connection soon after it reads
  # ours, still accepting sends it never delivers.
  use ExUnit.Case, async: true

  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @mib 1024 * 1024
  @chunk 64 * 1024

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    :ok
  end

  setup do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    on_exit(fn -> :gen_tcp.close(listen) end)
    %{listen: listen, port: port}
  end

  # A handshaken server socket and OTP's client, owned by the test process.
  defp open(ctx) do
    owner = self()

    client =
      Task.async(fn ->
        opts = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]
        {:ok, tls} = :ssl.connect(~c"localhost", ctx.port, opts, 5000)
        :ok = :ssl.controlling_process(tls, owner)
        tls
      end)

    identity = Path.join([@fixtures, "identity", "ec-p256"])

    {:ok, config} =
      Teals.config(
        certfile: Path.join(identity, "cert.pem"),
        keyfile: Path.join(identity, "key.pem")
      )

    {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, socket} = Teals.handshake(tcp, config, 5000)
    {socket, Task.await(client)}
  end

  # Sends size random bytes from the client in 64 KiB pieces, updating keys
  # every `every` bytes, alternately its own and both sides'; returns them.
  defp client_send(tls, size, every) do
    for offset <- 0..(size - 1)//@chunk, into: <<>> do
      :ok = update_keys(tls, offset, every)
      data = :crypto.strong_rand_bytes(@chunk)
      :ok = :ssl.send(tls, data)
      data
    end
  end

  defp update_keys(_tls, 0, _every), do: :ok
  defp update_keys(_tls, offset, every) when rem(offset, every) != 0, do: :ok

  defp update_keys(tls, offset, every) do
    type = if rem(div(offset, every), 2) == 1, do: :write, else: :read_write
    :ssl.update_keys(tls, type)
  end

  defp server_send(socket, size) do
    for _ <- 1..div(size, @chunk), into: <<>> do
      data = :crypto.strong_rand_bytes(@chunk)
      :ok = Teals.send(socket, data)
      data
    end
  end

  defp recv_all(recv, size, acc \\ []) do
    if size == 0 do
      IO.iodata_to_binary(acc)
    else
      {:ok, data} = recv.()
      recv_all(recv, size - byte_size(data), [acc | data])
    end
  end

  defp active_all(socket, size, acc \\ []) do
    if size == 0 do
      IO.iodata_to_binary(acc)
    else
      assert_receive {:teals, ^socket, data}, 5000
      active_all(socket, size - byte_size(data), [acc | data])
    end
  end

  # Bytes the server has handed to TCP, once nothing is left with its writer.
  defp send_oct(socket, tries \\ 100) do
    state = :sys.get_state(socket.pid)

    if state.queued > 0 and tries > 0 do
      Process.sleep(10)
      send_oct(socket, tries - 1)
    else
      {:ok, [send_oct: bytes]} = :inet.getstat(state.tcp, [:send_oct])
      bytes
    end
  end

  describe "before half-close" do
    # 4 MiB each way with 15 key updates from the client, half of them asking
    # the server to update too, while the server sends.
    test "data moves both ways through key updates, passive", ctx do
      {socket, tls} = open(ctx)
      sender = Task.async(fn -> server_send(socket, 4 * @mib) end)
      client = Task.async(fn -> client_send(tls, 4 * @mib, 256 * 1024) end)
      reader = Task.async(fn -> recv_all(fn -> :ssl.recv(tls, 0, 5000) end, 4 * @mib) end)

      assert recv_all(fn -> Teals.recv(socket, 0, 5000) end, 4 * @mib) == Task.await(client)
      assert Task.await(reader, 10_000) == Task.await(sender, 10_000)

      # Both keep working afterwards, in both directions.
      :ok = :ssl.send(tls, "after")
      assert Teals.recv(socket, 5, 5000) == {:ok, "after"}
      assert Teals.send(socket, "reply") == :ok
      assert :ssl.recv(tls, 5, 5000) == {:ok, "reply"}
    end

    test "data moves both ways through key updates, active", ctx do
      {socket, tls} = open(ctx)
      :ok = Teals.setopts(socket, active: true)
      sender = Task.async(fn -> server_send(socket, 4 * @mib) end)
      client = Task.async(fn -> client_send(tls, 4 * @mib, 256 * 1024) end)
      reader = Task.async(fn -> recv_all(fn -> :ssl.recv(tls, 0, 5000) end, 4 * @mib) end)

      assert active_all(socket, 4 * @mib) == Task.await(client)
      assert Task.await(reader, 10_000) == Task.await(sender, 10_000)
    end

    # The server sends nothing, so it never answers; the client's own updates
    # still go through, and the answer goes out with the first reply.
    test "a key update the server cannot answer yet", ctx do
      {socket, tls} = open(ctx)
      before = send_oct(socket)
      client = Task.async(fn -> client_send(tls, @mib, 128 * 1024) end)
      assert recv_all(fn -> Teals.recv(socket, 0, 5000) end, @mib) == Task.await(client)
      assert send_oct(socket) == before

      assert Teals.send(socket, "reply") == :ok
      assert :ssl.recv(tls, 5, 5000) == {:ok, "reply"}
      :ok = :ssl.send(tls, "after")
      assert Teals.recv(socket, 5, 5000) == {:ok, "after"}
    end
  end
end
