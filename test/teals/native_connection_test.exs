defmodule Teals.NativeConnectionTest do
  # The connection NIFs driven over a real TCP socket by a minimal loop, against
  # an OTP :ssl client. Teals.ConnectionTest covers the connection process.
  use ExUnit.Case, async: true

  # The TLS 1.2 client logs the server's alert.
  @moduletag :capture_log

  alias Teals.Native

  @fixtures Path.expand("../fixtures", __DIR__)
  @max 64 * 1024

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

  defp config(opts) do
    base = [certfile: identity("ec-p256", "cert.pem"), keyfile: identity("ec-p256", "key.pem")]
    {:ok, config} = Teals.config(base ++ opts)
    config.handle
  end

  # Connects from a task, which hands the socket to the test process.
  defp connect(port, opts) do
    owner = self()

    Task.async(fn ->
      opts = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]] ++ opts

      with {:ok, tls} <- :ssl.connect(~c"localhost", port, opts, 5000) do
        :ok = :ssl.controlling_process(tls, owner)
        {:ok, tls}
      end
    end)
  end

  defp client_cert do
    [certfile: identity("rsa2048", "cert.pem"), keyfile: identity("rsa2048", "key.pem")]
  end

  # Feeds what the socket delivers, at most 64 KiB per call, and sends the
  # replies. Returns the plaintext and the last state.
  defp pump(sock, conn, fun) do
    {:ok, data} = :gen_tcp.recv(sock, 0, 5000)
    feed_chunks(sock, conn, fun, data, <<>>)
  end

  defp feed_chunks(sock, conn, fun, data, plain) do
    {chunk, rest} =
      if byte_size(data) > @max, do: :erlang.split_binary(data, @max), else: {data, <<>>}

    case apply(Native, fun, [conn, chunk]) do
      {:ok, more, out, state} ->
        :ok = :gen_tcp.send(sock, out)
        plain = plain <> more

        if rest == <<>>, do: {:ok, plain, state}, else: feed_chunks(sock, conn, fun, rest, plain)

      {:error, reason, _plain, out} ->
        :gen_tcp.send(sock, out)
        {:error, reason}
    end
  end

  defp handshake(sock, conn) do
    case pump(sock, conn, :feed_handshake) do
      {:ok, "", :handshaking} -> handshake(sock, conn)
      {:ok, plain, state} -> {:ok, plain, state}
      {:error, reason} -> {:error, reason}
    end
  end

  # An open connection: its server socket, NIF handle and OTP client.
  defp open(ctx) do
    client = connect(ctx.port, [])
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config([]))
    {:ok, "", :open} = handshake(sock, conn)
    {:ok, tls} = Task.await(client)
    {sock, conn, tls}
  end

  defp read_until(sock, conn, state, acc \\ "") do
    case pump(sock, conn, :feed) do
      {:ok, plain, ^state} -> acc <> plain
      {:ok, plain, _} -> read_until(sock, conn, state, acc <> plain)
    end
  end

  test "handshake, peer certificate, ALPN and data both ways", ctx do
    client = connect(ctx.port, [alpn_advertised_protocols: ["h2", "http/1.1"]] ++ client_cert())
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config(verify: :request, alpn: ["http/1.1"]))
    assert {:error, :handshaking} = Native.encrypt(conn, "too early")
    assert_raise ArgumentError, fn -> Native.feed(conn, "x") end

    assert {:ok, "", :open} = handshake(sock, conn)
    {:ok, tls} = Task.await(client)

    assert Native.alpn_protocol(conn) == "http/1.1"
    assert {:ok, "http/1.1"} = :ssl.negotiated_protocol(tls)
    [{:Certificate, der, _}] = :public_key.pem_decode(File.read!(client_cert()[:certfile]))
    assert Native.peer_certificate(conn) == der

    payload = :crypto.strong_rand_bytes(200_000)
    :ok = :ssl.send(tls, payload)
    assert read_bytes(sock, conn, byte_size(payload)) == payload

    reply = :crypto.strong_rand_bytes(@max)
    {:ok, out} = Native.encrypt(conn, reply)
    :ok = :gen_tcp.send(sock, out)
    assert {:ok, ^reply} = :ssl.recv(tls, byte_size(reply), 5000)
  end

  # OTP 27's :ssl.shutdown(tls, :write) sends a TCP FIN without close_notify,
  # so a peer that keeps writing after close_notify is tested in Rust.
  test "the client's close_notify ends reading", ctx do
    client = connect(ctx.port, [])
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config([]))
    assert {:ok, "", :open} = handshake(sock, conn)
    {:ok, tls} = Task.await(client)

    :ok = :ssl.send(tls, "last words")
    # :ssl.close/1 waits for the server's close_notify, which never comes.
    {:ok, closer} = Task.start(fn -> receive do: (:close -> :ssl.close(tls)) end)
    :ok = :ssl.controlling_process(tls, closer)
    send(closer, :close)
    assert read_until(sock, conn, :read_closed) == "last words"
    assert {:ok, _} = Native.encrypt(conn, "writing is still allowed")

    # Later input is discarded at once, whatever its size.
    garbage = :binary.copy(<<0x17>>, @max)

    for _ <- 1..100 do
      assert {:ok, "", "", :read_closed} = Native.feed(conn, garbage)
    end
  end

  test "close_write sends close_notify after the data, once", ctx do
    client = connect(ctx.port, [])
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config([]))
    assert {:ok, "", :open} = handshake(sock, conn)
    {:ok, tls} = Task.await(client)

    {:ok, out} = Native.encrypt(conn, "bye")
    :ok = :gen_tcp.send(sock, [out, Native.close_write(conn)])
    assert Native.close_write(conn) == ""
    assert {:error, :write_closed} = Native.encrypt(conn, "late")
    assert {:ok, "bye"} = :ssl.recv(tls, 0, 5000)

    # Reading continues after our close_notify, and a key update the client
    # requests gets no reply: nothing follows close_notify.
    :ok = :ssl.update_keys(tls, :read_write)
    :ok = :ssl.send(tls, "still sending")
    assert read_silently(sock, conn, 13) == "still sending"

    # OTP's client reports the end only at the TCP FIN, which the connection
    # process sends after close_notify (section 4 of the tasks).
    :ok = :gen_tcp.shutdown(sock, :write)
    assert {:error, :closed} = :ssl.recv(tls, 0, 5000)

    # A record that fails to decrypt ends the connection without an alert.
    forged = <<0x17, 3, 3, 0, 32>> <> :binary.copy(<<0xAB>>, 32)
    assert {:error, {:tls, _}, "", ""} = Native.feed(conn, forged)
    assert {:error, :closed, "", ""} = Native.feed(conn, "x")
  end

  test "no client certificate and no ALPN", ctx do
    client = connect(ctx.port, [])
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config(verify: :request, alpn: ["http/1.1"]))
    assert {:ok, "", :open} = handshake(sock, conn)
    {:ok, _tls} = Task.await(client)
    assert Native.peer_certificate(conn) == nil
    assert Native.alpn_protocol(conn) == nil
  end

  test "a TLS 1.2 client is refused with an alert", ctx do
    client = connect(ctx.port, versions: [:"tlsv1.2"])

    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config([]))
    assert {:error, {:tls, message}} = handshake(sock, conn)
    assert is_binary(message)
    assert {:error, {:tls_alert, _}} = Task.await(client)
    assert {:error, :closed} = Native.encrypt(conn, "x")
  end

  test "inputs over 64 KiB raise badarg", ctx do
    client = connect(ctx.port, [])
    {:ok, sock} = :gen_tcp.accept(ctx.listen, 5000)
    {:ok, conn} = Native.connection_new(config([]))
    assert {:ok, "", :open} = handshake(sock, conn)
    {:ok, _tls} = Task.await(client)
    big = :binary.copy("a", @max + 1)
    assert_raise ArgumentError, fn -> Native.encrypt(conn, big) end
    assert_raise ArgumentError, fn -> Native.feed(conn, big) end
    assert_raise ArgumentError, fn -> Native.feed_handshake(conn, big) end
  end

  # Reads like read_bytes/4 and asserts the connection produces no ciphertext.
  # The NIF is built with panic = "unwind" (a compile_error! refuses anything
  # else), so Rustler catches the panic and raises :nif_panicked. The panic
  # message Rust prints on stderr is expected. Release artifacts leave out the
  # test-panic NIF.
  @tag :test_panic
  test "a panic raises in the caller while another connection keeps working", ctx do
    {_sock, victim, _tls} = open(ctx)
    {sock, conn, tls} = open(ctx)

    assert catch_error(Native.connection_panic(victim)) == :nif_panicked
    # The panic poisoned only that connection's lock.
    assert catch_error(Native.encrypt(victim, "x")) == :poisoned
    assert catch_error(Native.feed(victim, "x")) == :poisoned

    :ok = :ssl.send(tls, "after the panic")
    assert read_bytes(sock, conn, 15) == "after the panic"
    {:ok, out} = Native.encrypt(conn, "still working")
    :ok = :gen_tcp.send(sock, out)
    assert {:ok, "still working"} = :ssl.recv(tls, 0, 5000)
  end

  # Run only against a release artifact (MIX_ENV=artifact): it was built
  # without the test-panic feature, so the stub remains.
  @tag :release_artifact
  test "a release artifact has no test-panic NIF" do
    assert catch_error(Native.connection_panic(make_ref())) == :nif_not_loaded
  end

  defp read_silently(sock, conn, size, acc \\ "") do
    if byte_size(acc) >= size do
      acc
    else
      {:ok, data} = :gen_tcp.recv(sock, 0, 5000)
      {:ok, plain, "", :open} = Native.feed(conn, data)
      read_silently(sock, conn, size, acc <> plain)
    end
  end

  defp read_bytes(sock, conn, size, acc \\ "") do
    if byte_size(acc) >= size do
      acc
    else
      {:ok, plain, :open} = pump(sock, conn, :feed)
      read_bytes(sock, conn, size, acc <> plain)
    end
  end
end
