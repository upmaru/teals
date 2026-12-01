defmodule Teals.GatewayTest do
  # One listener carrying every kind of gateway traffic at once: a Cowboy
  # listener on Teals.Ranch with Teals.Cowboy.StreamHandler, configured as
  # the gateway is (self-signed ECDSA P-384, verify: :request, ALPN
  # http/1.1), serving plain HTTP, a cowboy_websocket through Plug, a raw
  # takeover relayed by another process, and the scripted Docker engine of
  # Teals.Test.Docker. The raw takeover's client is Go's crypto/tls
  # (test/go_client, case "upgrade"), which reads after its own
  # close_notify; the others are OTP's client and the Docker CLI.
  #
  # Not async: its burst of traffic, and the Go build, starved timing-bound
  # tests run beside it on CI runners (a 500 ms send_timeout, a handshake in
  # a fresh ASan VM), so it runs after them, alone.
  use ExUnit.Case, async: false

  alias Teals.Test.Docker

  @moduletag :go
  # Clients and Cowboy log closed connections.
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @source Path.expand("../go_client", __DIR__)
  @identity Path.join([@fixtures, "identity", "ec-p384"])
  @client Path.join([@fixtures, "client", "self-signed"])
  @mib 1024 * 1024

  defmodule Http do
    # Replies with the request's certificate and Cowboy's connection process.
    def init(req, state) do
      body = :erlang.term_to_binary({:cowboy_req.cert(req), req.pid})
      {:ok, :cowboy_req.reply(200, %{}, body, req), state}
    end
  end

  defmodule Upgrade do
    # A Plug that reports the upgrade request's certificate, as Cowboy
    # reports it, and upgrades to WebSocket.
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(%{adapter: {_, req}} = conn, %{test: test} = state) do
      send(test, {:cert, :websocket, :cowboy_req.cert(req)})

      Plug.Conn.upgrade_adapter(
        conn,
        :websocket,
        {Teals.GatewayTest.WebSocket, state, %{idle_timeout: :infinity}}
      )
    end
  end

  defmodule WebSocket do
    # Echoes each frame, and reports how the WebSocket ends.
    def websocket_init(state), do: {[], state}

    def websocket_handle({kind, data}, state) when kind in [:text, :binary],
      do: {[{kind, data}], state}

    def websocket_handle(_frame, state), do: {[], state}

    def websocket_info(info, state) do
      send(state.test, {:websocket_info, info})
      {[], state}
    end

    def terminate(reason, _req, state) do
      send(state.test, {:websocket_terminate, reason})
      :ok
    end
  end

  defmodule Raw do
    # A raw upgrade, as a hijack is, that reports the request's certificate;
    # its takeover moves the socket to a relay process, which reads to read
    # EOF, reports what arrived, then sends 1 MiB and closes.
    def init(req, test), do: {__MODULE__, req, test}

    def upgrade(%{pid: pid, streamid: stream} = req, env, __MODULE__, test) do
      send(test, {:cert, :raw, :cowboy_req.cert(req)})
      headers = %{"connection" => "Upgrade", "upgrade" => "raw"}
      send(pid, {{pid, stream}, {:switch_protocol, headers, __MODULE__, test}})
      {:ok, req, env}
    end

    def takeover(_parent, _ref, socket, transport, _opts, buffer, test) do
      # Linked, so stopping the listener also ends a relay still waiting.
      relay = spawn_link(fn -> receive do: (:go -> relay(socket, transport, buffer, test)) end)
      monitor = Process.monitor(relay)
      :ok = transport.controlling_process(socket, relay)
      send(relay, :go)
      receive do: ({:DOWN, ^monitor, _, _, _} -> exit(:normal))
    end

    # Waits for the test's :go before reading, so other traffic can run
    # while the session is certainly open.
    defp relay(socket, transport, buffer, test) do
      send(test, {:relay, self()})
      receive do: (:go -> :ok)
      send(test, {:raw_received, read(socket, transport, add(stream(), buffer))})
      send(test, {:raw_sent, reply(socket, transport, 1024 * 1024, stream())})
      transport.close(socket)
    end

    defp read(socket, transport, acc) do
      :ok = transport.setopts(socket, active: :once)
      {ok, closed, error, _passive} = transport.messages()

      receive do
        {^ok, ^socket, data} -> read(socket, transport, add(acc, data))
        {:teals_read_closed, ^socket} -> digest(acc)
        {^closed, ^socket} -> {:closed, digest(acc)}
        {^error, ^socket, reason} -> {reason, digest(acc)}
      end
    end

    # A client that closed without reading, as OTP's does in the certificate
    # test, ends the reply with the send's error.
    defp reply(_socket, _transport, 0, acc), do: digest(acc)

    defp reply(socket, transport, size, acc) do
      data = :crypto.strong_rand_bytes(min(size, 64 * 1024))

      case transport.send(socket, data) do
        :ok -> reply(socket, transport, size - byte_size(data), add(acc, data))
        {:error, reason} -> {reason, digest(acc)}
      end
    end

    defp stream, do: {0, :crypto.hash_init(:sha256)}
    defp add({n, hash}, data), do: {n + byte_size(data), :crypto.hash_update(hash, data)}
    defp digest({n, hash}), do: {n, Base.encode16(:crypto.hash_final(hash), case: :lower)}
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    go = System.find_executable("go") || flunk("go not found: run the tests through mise")
    # Its own path: other test modules build the same client concurrently.
    binary = Path.join([Mix.Project.build_path(), "go_client", "gateway", "teals-go-client"])

    # GOTOOLCHAIN=local: never download a toolchain.
    {output, status} =
      System.cmd(go, ["build", "-o", binary, "."],
        cd: @source,
        env: [{"GOTOOLCHAIN", "local"}, {"CGO_ENABLED", "0"}],
        stderr_to_stdout: true
      )

    if status != 0, do: flunk("go build failed:\n" <> output)
    %{client: binary}
  end

  # The gateway's listener; every test's traffic goes to one.
  setup do
    {:ok, config} =
      Teals.config(
        certfile: Path.join(@identity, "cert.pem"),
        keyfile: Path.join(@identity, "key.pem"),
        verify: :request,
        alpn: ["http/1.1"]
      )

    test = self()
    ref = make_ref()
    table = Docker.table(test)

    dispatch =
      :cowboy_router.compile([
        {:_,
         [
           {"/http", Http, []},
           {"/ws", Plug.Cowboy.Handler, {Upgrade, %{test: test}}},
           {"/raw", Raw, test},
           {:_, Docker.Engine, table}
         ]}
      ])

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config]},
        :cowboy_clear,
        %{
          env: %{dispatch: dispatch},
          stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
        }
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    %{port: :ranch.get_port(ref), table: table}
  end

  defp connect(port, opts) do
    base = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]
    {:ok, tls} = :ssl.connect(~c"localhost", port, base ++ opts, 5000)
    tls
  end

  defp client_opts do
    [certfile: Path.join(@client, "cert.pem"), keyfile: Path.join(@client, "key.pem")]
  end

  defp client_der do
    [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(client_opts()[:certfile]))
    der
  end

  # One keep-alive GET of /http; returns the certificate and connection
  # process it reports.
  defp get(tls) do
    :ok = :ssl.send(tls, "GET /http HTTP/1.1\r\nhost: localhost\r\n\r\n")
    {"HTTP/1.1 200 " <> _, headers, rest} = head(tls, "")
    [length] = for "content-length: " <> n <- headers, do: String.to_integer(n)
    :erlang.binary_to_term(read_exactly(tls, rest, length))
  end

  # Keep-alive GETs on `conns` connections at once, `n` on each; returns the
  # replies of each connection. Each connection ends with its task.
  defp http(port, conns, n, opts \\ []) do
    for _conn <- 1..conns, do: Task.async(fn -> requests(connect(port, opts), n) end)
  end

  defp requests(tls, n), do: for(_request <- 1..n, do: get(tls))

  # A response head's status line and header lines, and the bytes after it.
  defp head(tls, acc) do
    case :binary.split(acc, "\r\n\r\n") do
      [head, rest] ->
        [status | headers] = String.split(head, "\r\n")
        {status, Enum.map(headers, &String.downcase/1), rest}

      [_] ->
        {:ok, data} = :ssl.recv(tls, 0, 5000)
        head(tls, acc <> data)
    end
  end

  defp read_exactly(_tls, acc, length) when byte_size(acc) >= length, do: acc

  defp read_exactly(tls, acc, length) do
    {:ok, data} = :ssl.recv(tls, 0, 5000)
    read_exactly(tls, acc <> data, length)
  end

  # Opens a connection and upgrades it at `path`; returns it once the 101
  # response head has been read.
  defp upgrade(port, path, opts \\ []) do
    tls = connect(port, opts)

    protocol =
      if path == "/ws",
        do:
          "upgrade: websocket\r\nsec-websocket-version: 13\r\n" <>
            "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        else: "upgrade: raw\r\n"

    :ok =
      :ssl.send(
        tls,
        "GET #{path} HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\n#{protocol}\r\n"
      )

    assert {"HTTP/1.1 101 " <> _, _headers, ""} = head(tls, "")
    tls
  end

  # Sends a short masked text frame and reads its echo.
  defp echo(tls, text) when byte_size(text) < 126 do
    mask = :crypto.strong_rand_bytes(4)
    key = binary_part(:binary.copy(mask, div(byte_size(text), 4) + 1), 0, byte_size(text))

    :ok =
      :ssl.send(tls, [
        <<1::1, 0::3, 1::4, 1::1, byte_size(text)::7>>,
        mask,
        :crypto.exor(text, key)
      ])

    size = byte_size(text)
    {:ok, <<1::1, 0::3, 1::4, 0::1, ^size::7, echoed::binary>>} = :ssl.recv(tls, 2 + size, 5000)
    echoed
  end

  # Ends a WebSocket with the client's close_notify and no Close frame.
  defp close_websocket(tls) do
    closing = Task.async(fn -> :ssl.close(tls) end)
    assert_receive {:websocket_terminate, {:error, :closed}}, 5000
    # Our close_notify came back, so the connection closed.
    assert Task.await(closing) == :ok
    refute_received {:websocket_info, _}
  end

  # Runs the Go client's upgrade case on /raw, sending `size` bytes; returns
  # its summary.
  defp go_raw(ctx, size) do
    args =
      ["-addr", "127.0.0.1:#{ctx.port}", "-ca", Path.join(@identity, "cert.pem")] ++
        ["-case", "upgrade", "-path", "/raw", "-send", to_string(size)]

    {output, status} = System.cmd(ctx.client, args, stderr_to_stdout: true)
    assert status == 0, "Go client: #{status}\n#{output}"
    output |> String.split("\n", trim: true) |> List.last() |> :json.decode()
  end

  test "keep-alive HTTP, a WebSocket and a raw takeover at once", ctx do
    websocket = upgrade(ctx.port, "/ws")
    assert echo(websocket, "before") == "before"

    # The raw session is taken over and held open while the rest runs.
    raw = Task.async(fn -> go_raw(ctx, @mib) end)
    assert_receive {:relay, relay}, 10_000
    http = http(ctx.port, 4, 25)

    # The WebSocket carries frames while the HTTP requests run.
    for i <- 1..20, do: assert(echo(websocket, "frame #{i}") == "frame #{i}")

    # Each connection's requests are answered, all by one connection process.
    for task <- http do
      [{:undefined, pid} | _] = replies = Task.await(task, 15_000)
      assert replies == List.duplicate({:undefined, pid}, 25)
    end

    # The raw takeover's data arrives up to read EOF, and its reply after
    # read EOF reaches the client with close_notify and a FIN.
    send(relay, :go)
    result = Task.await(raw, 30_000)
    assert_receive {:raw_received, received}, 5000
    assert_receive {:raw_sent, sent}, 5000
    assert received == {result["sent"], result["sent_sha256"]}
    assert sent == {result["received"], result["received_sha256"]}
    assert result["end"] == "close_notify+fin"

    # The WebSocket outlived them, and ends on close_notify.
    assert echo(websocket, "after") == "after"
    close_websocket(websocket)
  end

  test "each kind of request reports the connection's certificate", %{port: port} do
    for {opts, cert} <- [{client_opts(), client_der()}, {[], :undefined}] do
      [replies] = port |> http(1, 2, opts) |> Task.await_many()
      assert [{^cert, _}, {^cert, _}] = replies

      websocket = upgrade(port, "/ws", opts)
      assert_received {:cert, :websocket, ^cert}
      assert echo(websocket, "hi") == "hi"
      close_websocket(websocket)

      raw = upgrade(port, "/raw", opts)
      assert_received {:cert, :raw, ^cert}
      assert_receive {:relay, relay}, 5000
      send(relay, :go)
      {:ok, _} = Task.start(fn -> :ssl.close(raw) end)
      assert_receive {:raw_received, {0, _}}, 5000
    end
  end

  @tag :docker
  @tag :tmp_dir
  test "the Docker CLI's exec -i among HTTP and WebSocket traffic", ctx do
    env = Docker.env(ctx.port, ctx.tmp_dir, @identity, @client)
    websocket = upgrade(ctx.port, "/ws")
    input = :crypto.strong_rand_bytes(256 * 1024)

    # The CLI's hijacked session is held open while the rest runs.
    :ets.insert(ctx.table, {:hold, self()})

    docker =
      Task.async(fn -> Docker.run(env, ctx.tmp_dir, ["exec", "-i", "c", "cat"], input) end)

    assert_receive {:session, session}, 30_000
    http = http(ctx.port, 2, 50)
    for i <- 1..20, do: assert(echo(websocket, "frame #{i}") == "frame #{i}")
    for replies <- Task.await_many(http, 15_000), do: assert(length(replies) == 50)

    send(session, :go)
    assert {0, output, _} = Task.await(docker, 60_000)
    assert output == input <> Docker.done(input)
    refute_received {:unknown, _, _}

    assert echo(websocket, "after") == "after"
    close_websocket(websocket)
  end
end
