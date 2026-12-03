defmodule Teals.ConnectionTest do
  # The connection process (handshake, passive and active reading, sending,
  # half-close, ownership and closing) against an OTP :ssl client and raw TCP
  # clients.
  use ExUnit.Case, async: true

  # Clients log the alerts they receive.
  @moduletag :capture_log

  alias Teals.Socket
  alias Teals.Test.Freezes

  @fixtures Path.expand("../fixtures", __DIR__)

  defp identity(name, file), do: Path.join([@fixtures, "identity", name, file])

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

  defp config(opts \\ []) do
    base = [certfile: identity("ec-p256", "cert.pem"), keyfile: identity("ec-p256", "key.pem")]
    {:ok, config} = Teals.config(base ++ opts)
    config
  end

  defp client_cert do
    [certfile: identity("rsa2048", "cert.pem"), keyfile: identity("rsa2048", "key.pem")]
  end

  # Connects from a task, which hands the socket to the test process.
  defp connect(port, opts \\ []) do
    owner = self()

    Task.async(fn ->
      opts = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]] ++ opts

      with {:ok, tls} <- :ssl.connect(~c"localhost", port, opts, 5000) do
        :ok = :ssl.controlling_process(tls, owner)
        {:ok, tls}
      end
    end)
  end

  # A handshaken server socket and its OTP client.
  defp open(ctx, server_opts \\ [], client_opts \\ []) do
    client = connect(ctx.port, client_opts)
    {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, socket} = Teals.handshake(tcp, config(server_opts), 5000)
    {:ok, tls} = Task.await(client)
    {socket, tls}
  end

  defp recv_all(socket, size, acc \\ []) do
    if size == 0 do
      IO.iodata_to_binary(acc)
    else
      {:ok, data} = Teals.recv(socket, 0, 5000)
      recv_all(socket, size - byte_size(data), [acc | data])
    end
  end

  # Waits until the TCP peer has closed, returning what it received.
  defp read_to_close(tcp, acc \\ "") do
    case :gen_tcp.recv(tcp, 0, 5000) do
      {:ok, data} -> read_to_close(tcp, acc <> data)
      {:error, :closed} -> acc
    end
  end

  describe "handshake" do
    test "completes with ALPN, the client certificate and addresses", ctx do
      {socket, tls} =
        open(
          ctx,
          [verify: :request, alpn: ["http/1.1"]],
          [alpn_advertised_protocols: ["h2", "http/1.1"]] ++ client_cert()
        )

      assert %Socket{} = socket
      assert Teals.negotiated_protocol(socket) == {:ok, "http/1.1"}
      assert {:ok, "http/1.1"} = :ssl.negotiated_protocol(tls)

      [{:Certificate, der, _}] = :public_key.pem_decode(File.read!(client_cert()[:certfile]))
      assert Teals.peercert(socket) == {:ok, der}

      assert Teals.peername(socket) == :ssl.sockname(tls)
      assert Teals.sockname(socket) == :ssl.peername(tls)
    end

    test "without a client certificate or ALPN", ctx do
      {socket, _tls} = open(ctx, verify: :request)
      assert Teals.peercert(socket) == {:error, :no_peercert}
      assert Teals.negotiated_protocol(socket) == {:error, :protocol_not_negotiated}
    end

    test "refuses a TLS 1.2 client and closes the socket", ctx do
      client =
        Task.async(fn ->
          :ssl.connect(
            ~c"localhost",
            ctx.port,
            [verify: :verify_none, versions: [:"tlsv1.2"]],
            5000
          )
        end)

      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      assert {:error, {:tls, _}} = Teals.handshake(tcp, config(), 5000)
      assert {:error, {:tls_alert, {:protocol_version, _}}} = Task.await(client)
      assert {:error, _} = :inet.peername(tcp)
    end

    test "refuses a missing certificate when required", ctx do
      server = config(verify: :required, cacertfile: Path.join([@fixtures, "ca", "cert.pem"]))
      client = connect(ctx.port)
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      assert {:error, {:tls, _}} = Teals.handshake(tcp, server, 5000)

      # TLS 1.3 clients finish first and see the alert on their next read.
      case Task.await(client) do
        {:ok, tls} ->
          assert {:error, {:tls_alert, {:certificate_required, _}}} = :ssl.recv(tls, 0, 5000)

        {:error, reason} ->
          assert {:tls_alert, {:certificate_required, _}} = reason
      end
    end

    test "sends an alert to a client that does not speak TLS", ctx do
      {:ok, raw} = :gen_tcp.connect({127, 0, 0, 1}, ctx.port, [:binary, active: false])
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      :ok = :gen_tcp.send(raw, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")

      assert {:error, {:tls, _}} = Teals.handshake(tcp, config(), 5000)
      # An alert record, then the close.
      assert <<0x15, 3, _, _::binary>> = read_to_close(raw)
    end

    test "times out on a silent client and closes the socket", ctx do
      {:ok, raw} = :gen_tcp.connect({127, 0, 0, 1}, ctx.port, [:binary, active: false])
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)

      started = System.monotonic_time(:millisecond)
      assert Teals.handshake(tcp, config(), 200) == {:error, :timeout}
      assert System.monotonic_time(:millisecond) - started >= 200
      assert Freezes.running_since(started) <= 1000
      assert read_to_close(raw) == ""
    end

    test "needs the caller to own the TCP socket", ctx do
      {:ok, _raw} = :gen_tcp.connect({127, 0, 0, 1}, ctx.port, [:binary, active: false])
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      config = config()

      assert Task.async(fn -> Teals.handshake(tcp, config, 1000) end) |> Task.await() ==
               {:error, :not_owner}

      assert {:ok, _} = :inet.peername(tcp)
    end
  end

  describe "passive recv" do
    test "returns what is available with length 0, exact lengths otherwise", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "hello")
      assert Teals.recv(socket, 0, 5000) == {:ok, "hello"}

      :ok = :ssl.send(tls, "hello ")
      :ok = :ssl.send(tls, "world")
      assert Teals.recv(socket, 11, 5000) == {:ok, "hello world"}

      :ok = :ssl.send(tls, "abcdef")
      assert Teals.recv(socket, 2, 5000) == {:ok, "ab"}
      assert Teals.recv(socket, 0, 5000) == {:ok, "cdef"}
    end

    test "delivers a large transfer in order", ctx do
      {socket, tls} = open(ctx)
      payload = :crypto.strong_rand_bytes(4 * 1024 * 1024)
      sender = Task.async(fn -> :ssl.send(tls, payload) end)
      assert recv_all(socket, byte_size(payload)) == payload
      assert Task.await(sender) == :ok
    end

    test "reads TCP only while a recv waits", ctx do
      {socket, tls} = open(ctx)
      {:ok, [recv_oct: handshake]} = :inet.getstat(socket.tcp, [:recv_oct])
      payload = :crypto.strong_rand_bytes(8 * 1024 * 1024)
      sender = Task.async(fn -> :ssl.send(tls, payload) end)

      # With no recv waiting the connection leaves the data in the kernel and
      # reads nothing past the handshake. (OTP's client returns from send
      # before its data leaves it, so the sender itself does not show this.)
      Process.sleep(300)
      assert {:ok, [recv_oct: ^handshake]} = :inet.getstat(socket.tcp, [:recv_oct])

      assert recv_all(socket, byte_size(payload)) == payload
      {:ok, [recv_oct: total]} = :inet.getstat(socket.tcp, [:recv_oct])
      assert total > byte_size(payload)
      assert Task.await(sender) == :ok
    end

    test "with timeout 0 takes what has already arrived", ctx do
      {socket, tls} = open(ctx)
      assert Teals.recv(socket, 0, 0) == {:error, :timeout}

      # The data waits in the kernel, as nothing reads it.
      :ok = :ssl.send(tls, "polled")
      Process.sleep(100)
      assert Teals.recv(socket, 0, 0) == {:ok, "polled"}

      :ok = :ssl.send(tls, "abc")
      Process.sleep(100)
      assert Teals.recv(socket, 4, 0) == {:error, :timeout}
      :ok = :ssl.send(tls, "d")
      Process.sleep(100)
      assert Teals.recv(socket, 4, 0) == {:ok, "abcd"}
    end

    test "stops reading TCP when a recv times out", ctx do
      {socket, tls} = open(ctx)
      assert Teals.recv(socket, 0, 100) == {:error, :timeout}
      {:ok, [recv_oct: before]} = :inet.getstat(socket.tcp, [:recv_oct])

      :ok = :ssl.send(tls, "unasked")
      Process.sleep(100)
      assert {:ok, [recv_oct: ^before]} = :inet.getstat(socket.tcp, [:recv_oct])
      assert Teals.recv(socket, 0, 5000) == {:ok, "unasked"}
    end

    test "times out without losing later data", ctx do
      {socket, tls} = open(ctx)
      assert Teals.recv(socket, 0, 0) == {:error, :timeout}
      assert Teals.recv(socket, 0, 100) == {:error, :timeout}
      :ok = :ssl.send(tls, "late")
      assert Teals.recv(socket, 0, 5000) == {:ok, "late"}
    end

    test "is for the owner only", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "mine")

      assert Task.async(fn -> Teals.recv(socket, 0, 1000) end) |> Task.await() ==
               {:error, :not_owner}

      assert Teals.recv(socket, 0, 5000) == {:ok, "mine"}
    end

    test "reports read EOF after the data, every time", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "bye")
      # OTP's close sends close_notify, then waits for ours, which a server
      # keeping its write side open does not send.
      {:ok, _} = Task.start(fn -> :ssl.close(tls) end)

      # A longer recv returns the rest before the reason.
      assert Teals.recv(socket, 10, 5000) == {:ok, "bye"}
      assert Teals.recv(socket, 0, 5000) == {:error, :read_closed}
      assert Teals.recv(socket, 0, 5000) == {:error, :read_closed}
    end

    test "reports truncation when TCP ends without close_notify", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "cut")
      # OTP's client sends a TCP FIN here, without close_notify.
      :ok = :ssl.shutdown(tls, :write)

      assert Teals.recv(socket, 0, 5000) == {:ok, "cut"}
      assert Teals.recv(socket, 0, 5000) == {:error, :truncated}
    end
  end

  defp ssl_recv_all(tls, size, acc \\ []) do
    if size == 0 do
      IO.iodata_to_binary(acc)
    else
      {:ok, data} = :ssl.recv(tls, 0, 10_000)
      ssl_recv_all(tls, size - byte_size(data), [acc | data])
    end
  end

  # Sends 16 MiB with `send_timeout` to a peer that reads 256 KiB every 50 ms:
  # the send lasts over three seconds and makes progress far more often than
  # the timeout. A runner that freezes the VM for most of a timeout (CI's
  # macOS runners have) times the send out rightly; the peer then sees a gap
  # of at least half the timeout between two reads, and such an attempt,
  # which proves nothing, is repeated, up to `attempts` in all.
  defp paced_send(ctx, send_timeout, attempts) do
    {socket, tls} = open(ctx)
    assert Teals.setopts(socket, send_timeout: send_timeout) == :ok
    payload = :crypto.strong_rand_bytes(16 * 1024 * 1024)
    started = System.monotonic_time(:millisecond)
    sender = Task.async(fn -> Teals.send(socket, payload) end)
    {received, reads} = paced_reads(tls, 64, [], [started])

    gap =
      reads |> Enum.chunk_every(2, 1, :discard) |> Enum.map(fn [b, a] -> b - a end) |> Enum.max()

    case Task.await(sender, 5000) do
      :ok ->
        assert IO.iodata_to_binary(received) == payload
        assert System.monotonic_time(:millisecond) - started > 2 * send_timeout
        :ok

      {:error, :timeout} when gap >= div(send_timeout, 2) and attempts > 1 ->
        Teals.close(socket)
        paced_send(ctx, send_timeout, attempts - 1)

      result ->
        flunk("send returned #{inspect(result)}; the peer's longest gap between reads: #{gap} ms")
    end
  end

  # Reads up to `count` blocks of 256 KiB, 50 ms apart, until one times out;
  # returns the data and the times of the reads, newest first.
  defp paced_reads(_tls, 0, data, reads), do: {Enum.reverse(data), reads}

  defp paced_reads(tls, count, data, reads) do
    Process.sleep(50)

    case :ssl.recv(tls, 256 * 1024, 5000) do
      {:ok, block} ->
        paced_reads(tls, count - 1, [block | data], [System.monotonic_time(:millisecond) | reads])

      {:error, _} ->
        {Enum.reverse(data), reads}
    end
  end

  defp queued(socket), do: :sys.get_state(socket.pid).queued

  # Once a send has reached the connection, holds its writer, as a peer that
  # has stopped reading holds it in a blocked send, so that closing has data
  # it cannot send. Waiting for TCP itself to stop proved unreliable: the OTP
  # client reads ahead on its own, and the kernel grows the client's receive
  # buffer while data arrives, so a close sometimes found everything sent and
  # returned at once (on CI too, where the test waited a fixed 300 ms).
  defp hold_writer(socket, sender) do
    wait_until(fn -> queued(socket) >= 512 * 1024 or not Process.alive?(sender.pid) end)
    assert Process.alive?(sender.pid), "the send ended before the writer could be held"
    writer = :sys.get_state(socket.pid).writer
    true = :erlang.suspend_process(writer)
    # No acknowledgement lowers it now; the waiting send refills it.
    wait_until(fn -> queued(socket) >= 512 * 1024 end)
    writer
  end

  defp wait_for_sends(socket, count, tries \\ 500) do
    cond do
      :queue.len(:sys.get_state(socket.pid).sends) == count -> :ok
      tries == 0 -> flunk("#{count} sends never waited")
      true -> Process.sleep(10) && wait_for_sends(socket, count, tries - 1)
    end
  end

  describe "send" do
    test "any process may send, in order", ctx do
      {socket, tls} = open(ctx)
      assert Teals.send(socket, "from the owner, ") == :ok
      assert Task.async(fn -> Teals.send(socket, ["from ", "a task"]) end) |> Task.await() == :ok
      assert ssl_recv_all(tls, 27) == "from the owner, from a task"
    end

    test "both sides move 32 MiB while the peer reads only after writing", ctx do
      {socket, tls} = open(ctx)
      size = 32 * 1024 * 1024
      up = :crypto.strong_rand_bytes(size)
      down = :crypto.strong_rand_bytes(size)

      client =
        Task.async(fn ->
          :ok = :ssl.send(tls, up)
          ssl_recv_all(tls, size)
        end)

      # The send waits on the peer, which waits on our reading.
      sender = Task.async(fn -> Teals.send(socket, down) end)
      assert recv_all(socket, size) == up
      assert Task.await(sender, 30_000) == :ok
      assert Task.await(client, 30_000) == down
    end

    test "blocks near the mark while the peer does not read", ctx do
      {socket, tls} = open(ctx)
      payload = :crypto.strong_rand_bytes(32 * 1024 * 1024)
      sender = Task.async(fn -> Teals.send(socket, payload) end)

      assert Task.yield(sender, 500) == nil
      # Below the 512 KiB mark plus the one chunk that crosses it.
      assert queued(socket) < 512 * 1024 + 64 * 1024 + 256

      assert ssl_recv_all(tls, byte_size(payload)) == payload
      assert Task.await(sender) == :ok
    end

    test "waiting sends go out in the order they arrived", ctx do
      {socket, tls} = open(ctx)
      first = :crypto.strong_rand_bytes(8 * 1024 * 1024)
      senders = [Task.async(fn -> Teals.send(socket, first) end)]
      wait_for_sends(socket, 1)

      # Each joins the queue before the next starts, behind the first, which
      # waits on a peer that is not reading.
      senders =
        Enum.reduce(1..3, senders, fn byte, senders ->
          sender = Task.async(fn -> Teals.send(socket, :binary.copy(<<byte>>, 65_536)) end)
          wait_for_sends(socket, byte + 1)
          senders ++ [sender]
        end)

      data = ssl_recv_all(tls, byte_size(first) + 3 * 65_536)
      assert Enum.map(senders, &Task.await/1) == [:ok, :ok, :ok, :ok]

      assert data ==
               first <>
                 :binary.copy(<<1>>, 65_536) <>
                 :binary.copy(<<2>>, 65_536) <> :binary.copy(<<3>>, 65_536)
    end

    test "concurrent sends never interleave", ctx do
      {socket, tls} = open(ctx)
      size = 1024 * 1024

      senders =
        for byte <- 1..4 do
          Task.async(fn -> Teals.send(socket, :binary.copy(<<byte>>, size)) end)
        end

      data = ssl_recv_all(tls, 4 * size)
      assert Enum.map(senders, &Task.await/1) == [:ok, :ok, :ok, :ok]

      for byte <- 1..4 do
        {start, 1} = :binary.match(data, <<byte>>)
        assert binary_part(data, start, size) == :binary.copy(<<byte>>, size)
      end
    end

    test "times out without progress, and the connection stays", ctx do
      {socket, _tls} = open(ctx)
      assert Teals.setopts(socket, send_timeout: 200) == :ok

      started = System.monotonic_time(:millisecond)
      assert Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) == {:error, :timeout}
      assert System.monotonic_time(:millisecond) - started < 5000
      assert Process.alive?(socket.pid)
      assert Teals.send(socket, "more") == {:error, :timeout}
    end

    test "send_timeout counts from the last progress, not from the start", ctx do
      assert paced_send(ctx, 1000, 3) == :ok
    end

    test "a waiting send keeps the send_timeout it started with", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, send_timeout: 300) == :ok

      sender =
        Task.async(fn -> Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) end)

      wait_for_sends(socket, 1)

      # Changed for later sends only. The peer then reads a little, which
      # restarts the waiting send's timer, and stops.
      assert Task.async(fn -> Teals.setopts(socket, send_timeout: :infinity) end) |> Task.await() ==
               :ok

      {:ok, _} = :ssl.recv(tls, 1024 * 1024, 5000)
      assert Task.await(sender, 5000) == {:error, :timeout}
    end

    test "send_timeout_close closes the connection on a timeout", ctx do
      {socket, tls} = open(ctx)
      ref = Process.monitor(socket.pid)

      setter =
        Task.async(fn -> Teals.setopts(socket, send_timeout: 200, send_timeout_close: true) end)

      assert Task.await(setter) == :ok

      assert Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) == {:error, :timeout}
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
      assert Teals.send(socket, "more") == {:error, :closed}
      assert {:error, _} = drain(tls)
    end

    test "a sender that is not the owner gets :closed when the owner exits", ctx do
      client = connect(ctx.port)
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      config = config()
      test = self()

      owner =
        spawn(fn ->
          receive do: (:go -> :ok)
          {:ok, socket} = Teals.handshake(tcp, config, 5000)
          send(test, {:socket, socket})
          receive do: (:exit -> :ok)
        end)

      :ok = :gen_tcp.controlling_process(tcp, owner)
      send(owner, :go)
      assert_receive {:socket, socket}, 5000
      {:ok, _tls} = Task.await(client)

      sender =
        Task.async(fn -> Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) end)

      assert Task.yield(sender, 300) == nil
      send(owner, :exit)
      assert Task.await(sender) == {:error, :closed}
    end

    test "setopts takes send_timeout and send_timeout_close only", ctx do
      {socket, _tls} = open(ctx)
      assert Teals.setopts(socket, send_timeout: :infinity, send_timeout_close: false) == :ok
      assert Teals.setopts(socket, send_timeout: -1) == {:error, :einval}
      assert Teals.setopts(socket, send_timeout_close: :yes) == {:error, :einval}
      assert Teals.setopts(socket, send_timeout: 100, nodelay: true) == {:error, :einval}
      # Nothing was set by the refused call.
      assert :sys.get_state(socket.pid).send_timeout == :infinity
    end
  end

  describe "half-close" do
    test "the peer's close_notify ends only reading, and none goes back", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "request")
      # OTP's close with a downgrade timeout sends close_notify, then waits
      # for ours: it gets it only if the server closes its write side. Only
      # the socket's owner may downgrade it.
      client =
        Task.async(fn ->
          receive do: (:go -> :ok)
          :ssl.close(tls, {self(), 500})
        end)

      :ok = :ssl.controlling_process(tls, client.pid)
      send(client.pid, :go)

      assert Teals.recv(socket, 0, 5000) == {:ok, "request"}
      assert Teals.recv(socket, 0, 5000) == {:error, :read_closed}
      # No close_notify came back. (OTP's downgrade overruns its timeout if
      # data arrives meanwhile, so the server writes only after it ends.)
      assert Task.await(client) == {:error, :timeout}

      # OTP then closed TCP: a FIN after close_notify leaves writing open.
      Process.sleep(100)
      assert Teals.recv(socket, 0, 1000) == {:error, :read_closed}
      assert Teals.send(socket, "reply") == :ok
      assert Process.alive?(socket.pid)
    end

    test "shutdown(:write) sends close_notify after earlier sends, and reading goes on", ctx do
      {socket, tls} = open(ctx)
      size = 4 * 1024 * 1024
      # Linux's loopback buffers can take a few MiB the peer never reads, so
      # the send is larger and the writer is held: the send waits, and
      # shutdown waits behind it.
      down = :crypto.strong_rand_bytes(32 * 1024 * 1024)
      up = :crypto.strong_rand_bytes(size)
      sender = Task.async(fn -> Teals.send(socket, down) end)
      writer = hold_writer(socket, sender)
      closer = Task.async(fn -> Teals.shutdown(socket, :write) end)
      wait_for_sends(socket, 2)
      assert Task.yield(closer, 200) == nil

      client =
        Task.async(fn ->
          :ok = :ssl.send(tls, up)
          data = ssl_recv_all(tls, byte_size(down))
          {data, :ssl.recv(tls, 0, 5000)}
        end)

      assert recv_all(socket, size) == up
      true = :erlang.resume_process(writer)
      assert Task.await(sender, 30_000) == :ok
      assert Task.await(closer, 30_000) == :ok
      assert Task.await(client, 30_000) == {down, {:error, :closed}}
      assert Teals.send(socket, "late") == {:error, :write_closed}
      assert Teals.shutdown(socket, :write) == :ok
    end

    test "a second shutdown(:write) also waits until close_notify is queued", ctx do
      {socket, tls} = open(ctx)
      # Held as in the previous test, so both shutdowns wait behind the send.
      down = :crypto.strong_rand_bytes(32 * 1024 * 1024)
      sender = Task.async(fn -> Teals.send(socket, down) end)
      writer = hold_writer(socket, sender)
      first = Task.async(fn -> Teals.shutdown(socket, :write) end)
      wait_for_sends(socket, 2)
      second = Task.async(fn -> Teals.shutdown(socket, :write) end)
      wait_for_sends(socket, 3)
      assert Task.yield(second, 200) == nil
      assert Task.yield(first, 0) == nil

      client =
        Task.async(fn ->
          data = ssl_recv_all(tls, byte_size(down))
          {data, :ssl.recv(tls, 0, 5000)}
        end)

      true = :erlang.resume_process(writer)
      assert Enum.map([sender, first, second], &Task.await(&1, 30_000)) == [:ok, :ok, :ok]
      # One close_notify, after the data.
      assert Task.await(client, 30_000) == {down, {:error, :closed}}
    end

    test "after shutdown(:write) the TCP write side ends, and the peer's close_notify closes",
         ctx do
      {socket, tls} = open(ctx)

      # OTP's client sometimes answers a close_notify that reaches it before
      # its own close with a bare FIN (on Linux, every time here), so it sends
      # its close_notify first, to wait in the kernel while the server is
      # passive. It then receives ours and is left with the TCP socket, which
      # reads EOF. Only the socket's owner may downgrade it.
      client =
        Task.async(fn ->
          receive do: (:go -> :ok)

          with {:ok, tcp} <- :ssl.close(tls, {self(), 5000}),
               do: {:ok, :gen_tcp.recv(tcp, 0, 5000)}
        end)

      :ok = :ssl.controlling_process(tls, client.pid)
      send(client.pid, :go)
      Process.sleep(100)

      # The server shuts down writing, then reads the peer's close_notify.
      assert Teals.shutdown(socket, :write) == :ok
      assert Task.await(client, 10_000) == {:ok, {:error, :closed}}
      assert Teals.recv(socket, 0, 5000) == {:error, :closed}
    end

    test "shutdown(:read) stops reading and leaves writing open", ctx do
      {socket, tls} = open(ctx)
      assert Teals.shutdown(socket, :read) == :ok
      :ok = :ssl.send(tls, "ignored")
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
      assert Teals.send(socket, "still here") == :ok
      assert ssl_recv_all(tls, 10) == "still here"
    end
  end

  describe "close" do
    test "delivers queued data, then close_notify, from any process", ctx do
      {socket, tls} = open(ctx)
      ref = Process.monitor(socket.pid)
      size = 2 * 1024 * 1024
      payload = :crypto.strong_rand_bytes(size)
      client = Task.async(fn -> {ssl_recv_all(tls, size), :ssl.recv(tls, 0, 5000)} end)

      assert Teals.send(socket, payload) == :ok
      assert Task.async(fn -> Teals.close(socket) end) |> Task.await() == :ok
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
      assert Task.await(client) == {payload, {:error, :closed}}

      assert Teals.close(socket) == :ok
      assert Teals.send(socket, "x") == {:error, :closed}
      assert Teals.shutdown(socket, :write) == {:error, :closed}
    end

    test "returns within close_timeout when the peer does not read", ctx do
      client = connect(ctx.port)
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      {:ok, socket} = Teals.handshake(tcp, config(close_timeout: 300), 5000)
      {:ok, tls} = Task.await(client)
      ref = Process.monitor(socket.pid)

      sender =
        Task.async(fn -> Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) end)

      hold_writer(socket, sender)

      started = System.monotonic_time(:millisecond)
      assert Teals.close(socket) == :ok
      assert System.monotonic_time(:millisecond) - started >= 300
      assert Freezes.running_since(started) <= 1000
      assert Task.await(sender) == {:error, :closed}
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 1000
      assert {:error, _} = drain(tls)
    end

    test "answers a waiting recv with :closed", ctx do
      {socket, _tls} = open(ctx)
      test = self()

      # Only the owner may recv, so close from another process while it waits.
      spawn(fn ->
        Process.sleep(100)
        send(test, {:closed, Teals.close(socket)})
      end)

      assert Teals.recv(socket, 0, 5000) == {:error, :closed}
      assert_receive {:closed, :ok}, 5000
    end
  end

  # Reads until the connection ends, returning how it ended.
  defp drain(tls) do
    case :ssl.recv(tls, 0, 5000) do
      {:ok, _data} -> drain(tls)
      error -> error
    end
  end

  # Active-mode data until `size` bytes, each message at most 64 KiB.
  defp active_all(socket, size, acc \\ []) do
    if size <= 0 do
      IO.iodata_to_binary(acc)
    else
      receive do
        {:teals, ^socket, data} when byte_size(data) <= 64 * 1024 ->
          active_all(socket, size - byte_size(data), [acc | data])
      after
        5000 -> {:incomplete, IO.iodata_to_binary(acc)}
      end
    end
  end

  # The client's TCP socket under OTP's TLS.
  defp raw({:sslsocket, {:gen_tcp, raw, _, _}, _}), do: raw

  describe "active mode" do
    test "set by another process while a recv waits, it takes over after that recv", ctx do
      {socket, tls} = open(ctx)

      other =
        spawn(fn ->
          receive do: (:go -> :ok)
          :ok = Teals.setopts(socket, active: true)
          :ok = :ssl.send(tls, "abc")
        end)

      Process.send_after(other, :go, 100)
      assert Teals.recv(socket, 1, 5000) == {:ok, "a"}
      assert_receive {:teals, ^socket, "bc"}, 5000

      :ok = :ssl.send(tls, "more")
      assert_receive {:teals, ^socket, "more"}, 5000
    end

    test "a recv that times out after another process set active hands over to it", ctx do
      {socket, tls} = open(ctx)

      spawn(fn ->
        Process.sleep(100)
        :ok = Teals.setopts(socket, active: true)
      end)

      assert Teals.recv(socket, 0, 300) == {:error, :timeout}
      :ok = :ssl.send(tls, "after the timeout")
      assert_receive {:teals, ^socket, "after the timeout"}, 5000
    end

    test "turned off while the peer is idle, a polling recv still reads", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, active: true) == :ok
      assert Teals.setopts(socket, active: false) == :ok
      assert Teals.recv(socket, 0, 0) == {:error, :timeout}

      :ok = :ssl.send(tls, "read after the poll")
      assert Teals.recv(socket, 0, 5000) == {:ok, "read after the poll"}
    end

    test "active: :once delivers one message, then waits for the next arm", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "one")
      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals, ^socket, "one"}, 5000

      :ok = :ssl.send(tls, "two")
      refute_receive {:teals, ^socket, _}, 200
      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals, ^socket, "two"}, 5000
      refute_receive {:teals_passive, ^socket}, 100
    end

    test "recv is refused while active", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, active: true) == :ok
      assert Teals.recv(socket, 0, 100) == {:error, :einval}
      assert Teals.setopts(socket, active: false) == :ok
      :ok = :ssl.send(tls, "passive")
      assert Teals.recv(socket, 0, 5000) == {:ok, "passive"}
    end

    test "active: true delivers a large transfer in order", ctx do
      {socket, tls} = open(ctx)
      payload = :crypto.strong_rand_bytes(4 * 1024 * 1024)
      assert Teals.setopts(socket, active: true) == :ok
      sender = Task.async(fn -> :ssl.send(tls, payload) end)
      assert active_all(socket, byte_size(payload)) == payload
      assert Task.await(sender) == :ok
    end

    test "active: n counts messages, then sends :teals_passive", ctx do
      {socket, tls} = open(ctx)
      # A count adds to the one set.
      assert Teals.setopts(socket, active: 2) == :ok
      assert Teals.setopts(socket, active: 1) == :ok

      for word <- ["a", "b", "c"] do
        :ok = :ssl.send(tls, word)
        assert_receive {:teals, ^socket, ^word}, 5000
      end

      assert_receive {:teals_passive, ^socket}, 1000
      :ok = :ssl.send(tls, "d")
      refute_receive {:teals, ^socket, _}, 200

      # At 0 or less the socket is passive and says so.
      assert Teals.setopts(socket, active: -5) == :ok
      assert_receive {:teals_passive, ^socket}, 1000
      assert Teals.recv(socket, 0, 5000) == {:ok, "d"}

      assert Teals.setopts(socket, active: 40_000) == {:error, :einval}
      assert Teals.setopts(socket, active: :twice) == {:error, :einval}
    end

    test "reads TCP only while the owner wants data", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "x")
      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals, ^socket, "x"}, 5000

      {:ok, [recv_oct: before]} = :inet.getstat(socket.tcp, [:recv_oct])
      payload = :crypto.strong_rand_bytes(8 * 1024 * 1024)
      sender = Task.async(fn -> :ssl.send(tls, payload) end)
      Process.sleep(300)
      assert {:ok, [recv_oct: ^before]} = :inet.getstat(socket.tcp, [:recv_oct])

      assert Teals.setopts(socket, active: true) == :ok
      assert active_all(socket, byte_size(payload)) == payload
      assert Task.await(sender) == :ok
    end

    test "read EOF disarms the socket and comes once on each arm", ctx do
      {socket, tls} = open(ctx)
      :ok = :ssl.send(tls, "bye")
      {:ok, _} = Task.start(fn -> :ssl.close(tls) end)

      assert Teals.setopts(socket, active: true) == :ok
      assert_receive {:teals, ^socket, "bye"}, 5000
      assert_receive {:teals_read_closed, ^socket}, 5000
      refute_receive {:teals_passive, ^socket}, 100

      # Ignored, then armed again in the same process: once more each time,
      # and not repeated while armed, whatever else happens on the socket.
      assert Teals.setopts(socket, active: true) == :ok
      assert_receive {:teals_read_closed, ^socket}, 1000
      assert Teals.setopts(socket, send_timeout: 1000) == :ok
      assert Teals.send(socket, "still writing") == :ok
      refute_receive {:teals_read_closed, ^socket}, 200

      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals_read_closed, ^socket}, 1000
      assert Teals.recv(socket, 0, 1000) == {:error, :read_closed}
    end

    test "read EOF reported before a takeover reaches the new owner when it arms", ctx do
      {socket, tls} = open(ctx)
      {:ok, _} = Task.start(fn -> :ssl.close(tls) end)
      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals_read_closed, ^socket}, 5000

      test = self()

      new_owner =
        spawn(fn ->
          receive do: (:go -> :ok)
          # Nothing was moved: the old owner had taken the message.
          moved = receive do: (message -> message), after: (0 -> nil)
          :ok = Teals.setopts(socket, active: :once)

          receive do
            message -> send(test, {:new_owner, moved, message})
          after
            5000 -> send(test, {:new_owner, moved, :nothing})
          end
        end)

      assert Teals.controlling_process(socket, new_owner) == :ok
      send(new_owner, :go)
      assert_receive {:new_owner, nil, {:teals_read_closed, ^socket}}, 6000
    end

    test "both directions ended is reported as closed, once", ctx do
      {socket, tls} = open(ctx)

      # OTP's client sometimes answers a close_notify that reaches it before
      # its own close with a bare FIN, so it sends its close_notify first, to
      # wait in the kernel while the server is passive. Only the socket's
      # owner may downgrade it.
      client =
        Task.async(fn ->
          receive do: (:go -> :ok)
          :ssl.close(tls, {self(), 5000})
        end)

      :ok = :ssl.controlling_process(tls, client.pid)
      send(client.pid, :go)
      Process.sleep(100)

      # The server shuts down writing, then reads the peer's close_notify.
      assert Teals.shutdown(socket, :write) == :ok
      assert {:ok, _tcp} = Task.await(client)
      assert Teals.setopts(socket, active: true) == :ok
      assert_receive {:teals_closed, ^socket}, 5000

      assert Teals.setopts(socket, active: :once) == :ok
      refute_receive {:teals_closed, ^socket}, 200
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
    end

    test "truncation is reported as an error", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, active: true) == :ok
      :ok = :ssl.send(tls, "cut")
      :ok = :ssl.shutdown(tls, :write)

      assert_receive {:teals, ^socket, "cut"}, 5000
      assert_receive {:teals_error, ^socket, :truncated}, 5000
      refute_receive {:teals_read_closed, ^socket}, 100
    end
  end

  describe "half_close: false" do
    test "the peer's close_notify closes after the data, and close_notify goes back", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, half_close: false) == :ok
      :ok = :ssl.send(tls, "last")
      # OTP's close waits about 5 s for a close_notify in reply.
      closer = Task.async(fn -> :ssl.close(tls) end)

      assert Teals.recv(socket, 10, 5000) == {:ok, "last"}
      assert Teals.recv(socket, 0, 5000) == {:error, :closed}
      assert Task.yield(closer, 2000) == {:ok, :ok}
      assert Teals.send(socket, "late") == {:error, :closed}
      assert Teals.shutdown(socket, :write) == :ok
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
    end

    test "a recv with timeout 0 also closes on the peer's close_notify", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, half_close: false) == :ok
      :ok = :ssl.send(tls, "last")
      closer = Task.async(fn -> :ssl.close(tls) end)

      # Both arrive while nothing reads; the polling recv reads them.
      Process.sleep(200)
      assert Teals.recv(socket, 10, 0) == {:ok, "last"}
      assert Teals.recv(socket, 0, 0) == {:error, :closed}
      assert Task.yield(closer, 2000) == {:ok, :ok}
      assert Teals.send(socket, "late") == {:error, :closed}
    end

    test "an active owner gets the data, then :teals_closed", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, half_close: false, active: true) == :ok
      :ok = :ssl.send(tls, "data")
      closer = Task.async(fn -> :ssl.close(tls) end)

      assert_receive {:teals, ^socket, "data"}, 5000
      assert_receive {:teals_closed, ^socket}, 5000
      assert Task.yield(closer, 2000) == {:ok, :ok}
      refute_received {:teals_read_closed, ^socket}
    end

    test "close_notify waits behind the sends already waiting", ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, half_close: false, active: true) == :ok
      size = 8 * 1024 * 1024

      # The peer reads nothing, so the send waits.
      sender = Task.async(fn -> Teals.send(socket, :crypto.strong_rand_bytes(size)) end)
      assert Task.yield(sender, 200) == nil

      # OTP's downgrade sends close_notify and keeps TCP open while it waits
      # for ours. (It reads no data meanwhile, so whether the client gets the
      # rest before close_notify is left to the Go cases of 5.1.) Only the
      # socket's owner may downgrade it.
      closer =
        Task.async(fn ->
          receive do: (:go -> :ok)
          :ssl.close(tls, {self(), 10_000})
        end)

      :ok = :ssl.controlling_process(tls, closer.pid)
      send(closer.pid, :go)
      assert_receive {:teals_closed, ^socket}, 5000

      # The waiting send is kept, with close_notify queued behind it; a new
      # one is refused.
      assert Teals.send(socket, "late") == {:error, :closed}
      assert Task.yield(sender, 200) == nil
      state = :sys.get_state(socket.pid)
      assert state.write == :closing
      assert [{_from, _rest, _timer}, {:shutdown, nil}] = :queue.to_list(state.sends)

      assert Teals.close(socket) == :ok
      assert Task.await(sender) == {:error, :closed}
      Task.shutdown(closer, :brutal_kill)
    end

    test "set after read EOF, the next arm reports the connection closed", ctx do
      {socket, tls} = open(ctx)
      closer = Task.async(fn -> :ssl.close(tls) end)
      assert Teals.setopts(socket, active: :once) == :ok
      assert_receive {:teals_read_closed, ^socket}, 5000
      assert Teals.send(socket, "still open") == :ok

      assert Teals.setopts(socket, half_close: false, active: :once) == :ok
      assert_receive {:teals_closed, ^socket}, 1000
      assert Teals.send(socket, "late") == {:error, :closed}
      assert Task.yield(closer, 2000) == {:ok, :ok}
    end

    test "set after read EOF, the next recv reports the connection closed", ctx do
      {socket, tls} = open(ctx)
      closer = Task.async(fn -> :ssl.close(tls) end)
      assert Teals.recv(socket, 0, 5000) == {:error, :read_closed}

      assert Teals.setopts(socket, half_close: false) == :ok
      assert Teals.recv(socket, 0, 1000) == {:error, :closed}
      assert Task.yield(closer, 2000) == {:ok, :ok}
    end

    test "is a boolean", ctx do
      {socket, _tls} = open(ctx)
      assert Teals.setopts(socket, half_close: :maybe) == {:error, :einval}
      assert :sys.get_state(socket.pid).half_close == true
    end
  end

  # A handshaken socket owned by a spawned process, which runs the functions
  # it is sent.
  defp open_owned(ctx, server_opts \\ []) do
    client = connect(ctx.port)
    {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
    config = config(server_opts)
    test = self()

    owner =
      spawn(fn ->
        receive do: (:go -> :ok)
        {:ok, socket} = Teals.handshake(tcp, config, 5000)
        send(test, {:socket, socket})
        owner_loop()
      end)

    :ok = :gen_tcp.controlling_process(tcp, owner)
    send(owner, :go)
    assert_receive {:socket, socket}, 5000
    {:ok, tls} = Task.await(client)
    {owner, socket, tls}
  end

  defp owner_loop do
    receive do
      {:run, from, fun} ->
        send(from, {:ran, fun.()})
        owner_loop()

      {:run_and_exit, fun} ->
        fun.()
    end
  end

  describe "ownership" do
    test "controlling_process moves queued messages in order, ahead of later ones", ctx do
      {socket, tls} = open(ctx)
      test = self()
      payload = :crypto.strong_rand_bytes(8 * 1024 * 1024)

      new_owner =
        spawn(fn ->
          receive do: (:go -> :ok)
          send(test, {:received, active_all(socket, byte_size(payload))})
        end)

      assert Teals.setopts(socket, active: true) == :ok
      sender = Task.async(fn -> :ssl.send(tls, payload) end)

      # Hand over once some messages wait here, while more arrive.
      wait_for_messages(4)
      assert Teals.controlling_process(socket, new_owner) == :ok
      assert Teals.recv(socket, 0, 100) == {:error, :not_owner}
      send(new_owner, :go)

      assert_receive {:received, received}, 15_000
      assert received == payload
      refute_received {:teals, ^socket, _}
      assert Task.await(sender) == :ok
    end

    test "data that arrives during a handover follows the moved messages", ctx do
      {socket, tls} = open(ctx)
      test = self()

      new_owner =
        spawn(fn ->
          receive do: (:go -> :ok)
          first = receive do: (message -> message), after: (5000 -> nil)
          second = receive do: (message -> message), after: (5000 -> nil)
          send(test, {:received, [first, second]})
        end)

      assert Teals.setopts(socket, active: true) == :ok
      :ok = :ssl.send(tls, "early")
      wait_for_messages(1)

      # The two steps of Teals.controlling_process/2, with data arriving
      # between them, while messages for the new owner are held.
      assert Teals.Connection.controlling_process(socket.pid, new_owner) == :ok
      :ok = :ssl.send(tls, "late")
      wait_until(fn -> :sys.get_state(socket.pid).buffer == "late" end)
      assert_received {:teals, ^socket, "early"} = moved
      assert Teals.Connection.release(socket.pid, [moved]) == :ok

      send(new_owner, :go)

      assert_receive {:received, [{:teals, ^socket, "early"}, {:teals, ^socket, "late"}]},
                     6000
    end

    test "only the owner hands over, and to itself changes nothing", ctx do
      {socket, tls} = open(ctx)

      assert Task.async(fn -> Teals.controlling_process(socket, self()) end) |> Task.await() ==
               {:error, :not_owner}

      :ok = :ssl.send(tls, "kept")
      assert Teals.setopts(socket, active: :once) == :ok
      wait_for_messages(1)
      assert Teals.controlling_process(socket, self()) == :ok
      assert_received {:teals, ^socket, "kept"}
    end

    test "a process that is not the owner sets options, sends and shuts down writing",
         ctx do
      {socket, tls} = open(ctx)
      assert Teals.setopts(socket, active: true) == :ok
      :ok = :ssl.send(tls, "up 1")
      assert_receive {:teals, ^socket, "up 1"}, 5000

      writer =
        Task.async(fn ->
          :ok = Teals.setopts(socket, send_timeout: 5000)
          :ok = Teals.send(socket, "response")
          receive do: (:shut -> Teals.shutdown(socket, :write))
        end)

      assert ssl_recv_all(tls, 8) == "response"
      assert :sys.get_state(socket.pid).send_timeout == 5000
      :ok = :ssl.send(tls, "up 2")
      assert_receive {:teals, ^socket, "up 2"}, 5000

      send(writer.pid, :shut)
      assert Task.await(writer) == :ok
      assert :ssl.recv(tls, 0, 5000) == {:error, :closed}
    end
  end

  defp wait_for_messages(count) do
    if Process.info(self(), :message_queue_len) < {:message_queue_len, count} do
      Process.sleep(1)
      wait_for_messages(count)
    end
  end

  # Polls `check` until it holds; fails after five seconds rather than leaving
  # the test to ExUnit's timeout.
  defp wait_until(check, deadline \\ System.monotonic_time(:millisecond) + 5000) do
    cond do
      check.() ->
        :ok

      System.monotonic_time(:millisecond) > deadline ->
        flunk("the condition did not hold within 5 s")

      true ->
        Process.sleep(1)
        wait_until(check, deadline)
    end
  end

  describe "connection end" do
    test "the owner's exit closes the connection", ctx do
      client = connect(ctx.port)
      {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
      config = config()
      test = self()

      owner =
        spawn(fn ->
          receive do: (:go -> :ok)
          {:ok, socket} = Teals.handshake(tcp, config, 5000)
          send(test, {:socket, socket})
          receive do: (:exit -> :ok)
        end)

      :ok = :gen_tcp.controlling_process(tcp, owner)
      send(owner, :go)
      assert_receive {:socket, socket}, 5000
      {:ok, tls} = Task.await(client)
      ref = Process.monitor(socket.pid)
      send(owner, :exit)

      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
      assert {:error, :closed} = :ssl.recv(tls, 0, 5000)
      assert Teals.recv(socket, 0, 100) == {:error, :closed}
      assert Teals.peercert(socket) == {:error, :closed}
    end

    test "a TLS failure after the handshake ends the connection", ctx do
      {socket, tls} = open(ctx)
      ref = Process.monitor(socket.pid)
      # A record no key decrypts, on the client's TCP socket.
      :ok = :gen_tcp.send(raw(tls), <<0x17, 3, 3, 0, 32>> <> :binary.copy(<<0xAB>>, 32))

      assert {:error, {:tls, _}} = Teals.recv(socket, 0, 5000)
      # The owner is told in any mode.
      assert_receive {:teals_error, ^socket, {:tls, _}}, 1000
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
      assert Teals.recv(socket, 0, 100) == {:error, :closed}
    end

    test "an active owner is told of a failure", ctx do
      {socket, tls} = open(ctx)
      ref = Process.monitor(socket.pid)
      assert Teals.setopts(socket, active: true) == :ok
      :ok = :gen_tcp.send(raw(tls), <<0x17, 3, 3, 0, 32>> <> :binary.copy(<<0xAB>>, 32))

      assert_receive {:teals_error, ^socket, {:tls, _}}, 5000
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
    end

    test "the owner's exit right after sending delivers it all, then close_notify", ctx do
      {owner, socket, tls} = open_owned(ctx)
      ref = Process.monitor(socket.pid)
      size = 4 * 1024 * 1024
      payload = :crypto.strong_rand_bytes(size)
      client = Task.async(fn -> {ssl_recv_all(tls, size), :ssl.recv(tls, 0, 5000)} end)

      send(owner, {:run_and_exit, fn -> :ok = Teals.send(socket, payload) end})

      assert Task.await(client, 10_000) == {payload, {:error, :closed}}
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 5000
    end

    test "the owner's death closes TCP within close_timeout when the peer does not read",
         ctx do
      {owner, socket, tls} = open_owned(ctx, close_timeout: 300)
      ref = Process.monitor(socket.pid)

      sender =
        Task.async(fn -> Teals.send(socket, :crypto.strong_rand_bytes(32 * 1024 * 1024)) end)

      hold_writer(socket, sender)

      started = System.monotonic_time(:millisecond)
      Process.exit(owner, :kill)
      assert_receive {:DOWN, ^ref, :process, _, :normal}, 2000
      assert System.monotonic_time(:millisecond) - started >= 300
      assert Freezes.running_since(started) <= 1000
      assert Task.await(sender) == {:error, :closed}
      assert {:error, _} = drain(tls)
    end
  end
end
