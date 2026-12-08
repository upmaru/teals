defmodule Teals.BanditTest do
  use ExUnit.Case, async: true

  alias Plug.Conn
  alias Teals.Connection
  alias Teals.Test.GoClient
  alias Teals.ThousandIsland, as: Transport

  @loopback {127, 0, 0, 1}
  @timeout 5_000
  @fixtures Path.expand("../fixtures", __DIR__)
  @cert Path.join(@fixtures, "identity/chain/cert.pem")
  @key Path.join(@fixtures, "identity/chain/key.pem")
  @ca Path.join(@fixtures, "ca/cert.pem")
  @request "GET / HTTP/1.1\r\nhost: localhost\r\n\r\n"

  @moduletag :capture_log

  defmodule WebSocket do
    @behaviour WebSock

    @impl true
    def init({test, path}) do
      send(test, {:websocket, self()})

      case path do
        ["ws", "close"] -> {:stop, :normal, {1000, "bye"}, test}
        _ -> {:ok, test}
      end
    end

    @impl true
    def handle_in({data, opcode: opcode}, test), do: {:push, {opcode, data}, test}

    @impl true
    def handle_info({opcode, data}, test) when opcode in [:text, :binary],
      do: {:push, {opcode, data}, test}

    @impl true
    def terminate(reason, test), do: send(test, {:websocket_terminated, self(), reason})
  end

  def plug(%{path_info: ["ws" | _]} = conn, %{test: test}) do
    Conn.upgrade_adapter(
      conn,
      :websocket,
      {WebSocket, {test, conn.path_info}, timeout: :infinity}
    )
  end

  def plug(conn, %{test: test} = opts) do
    send(test, {
      :request,
      conn.scheme,
      self(),
      Conn.get_peer_data(conn),
      Conn.get_sock_data(conn),
      Conn.get_ssl_data(conn)
    })

    case conn.path_info do
      ["file"] ->
        {path, offset, length} = opts.file
        Conn.send_file(conn, 200, path, offset, length)

      _ ->
        Conn.send_resp(conn, 200, Atom.to_string(conn.scheme))
    end
  end

  defp options(opts, transport_opts, plug_opts) do
    {thousand_island, opts} = Keyword.pop(opts, :thousand_island_options, [])

    defaults = [
      plug: {&plug/2, Map.put(plug_opts, :test, self())},
      scheme: :https,
      certfile: @cert,
      keyfile: @key,
      ip: @loopback,
      port: 0,
      startup_log: false
    ]

    thousand_island =
      Keyword.merge(
        [
          transport_module: Transport,
          transport_options: transport_opts,
          read_timeout: :infinity,
          num_acceptors: 1
        ],
        thousand_island
      )

    Keyword.put(Keyword.merge(defaults, opts), :thousand_island_options, thousand_island)
  end

  defp listen(opts \\ [], transport_opts \\ [], plug_opts \\ %{}) do
    child =
      Supervisor.child_spec({Bandit, options(opts, transport_opts, plug_opts)}, id: make_ref())

    listener = start_supervised!(child)
    assert {:ok, {@loopback, port}} = ThousandIsland.listener_info(listener)
    assert port > 0
    port
  end

  defp start_error(opts, transport_opts) do
    child = Supervisor.child_spec({Bandit, options(opts, transport_opts, %{})}, id: make_ref())
    assert {:error, {reason, _child}} = start_supervised(child)
    reason
  end

  defp connect(port, options \\ []),
    do: :ssl.connect(@loopback, port, tls_options(options), @timeout)

  defp tls_options(options) do
    defaults = [
      mode: :binary,
      active: false,
      verify: :verify_peer,
      cacertfile: @ca,
      server_name_indication: ~c"localhost",
      versions: [:"tlsv1.3"]
    ]

    Keyword.merge(defaults, options)
  end

  # The client can observe a TCP close before its TLS API reports the alert.
  # Match Thousand Island's server-side outcome to this exact connection.
  defp rejected_handshake(port, options) do
    assert {:ok, tcp} = :gen_tcp.connect(@loopback, port, [:binary, active: false], @timeout)
    assert {:ok, {@loopback, peer_port}} = :inet.sockname(tcp)
    ref = make_ref()

    assert :ok =
             :telemetry.attach(
               ref,
               [:thousand_island, :connection, :stop],
               &__MODULE__.forward_handshake_error/4,
               {self(), ref, peer_port}
             )

    try do
      result =
        case :ssl.connect(tcp, tls_options(options), @timeout) do
          {:ok, tls} ->
            _ = :ssl.send(tls, @request)
            :ssl.recv(tls, 0, @timeout)

          {:error, _} = error ->
            error
        end

      assert {:error, _} = result
      assert_receive {^ref, {:tls, reason}}, @timeout
      reason
    after
      :telemetry.detach(ref)
      :gen_tcp.close(tcp)
    end
  end

  def forward_handshake_error(_event, _measurements, %{remote_port: port, error: error}, {
        pid,
        ref,
        port
      }) do
    send(pid, {ref, error})
  end

  def forward_handshake_error(_event, _measurements, _metadata, _opts), do: :ok

  defp response(tls, request \\ @request) do
    assert :ok = :ssl.send(tls, request)
    assert :ok = :ssl.setopts(tls, packet: :http_bin)
    assert {:ok, {:http_response, {1, 1}, 200, _}} = :ssl.recv(tls, 0, @timeout)
    length = content_length(tls, nil)
    assert :ok = :ssl.setopts(tls, packet: :raw)
    assert length > 0
    assert {:ok, body} = :ssl.recv(tls, length, @timeout)
    body
  end

  defp content_length(tls, length) do
    case :ssl.recv(tls, 0, @timeout) do
      {:ok, {:http_header, _, :"Content-Length", _, size}} ->
        content_length(tls, String.to_integer(size))

      {:ok, {:http_header, _, _, _, _}} ->
        content_length(tls, length)

      {:ok, :http_eoh} ->
        length
    end
  end

  defp go(port, case_name, args) do
    {output, status} =
      System.cmd(
        GoClient.binary(),
        go_args(port, case_name, args),
        stderr_to_stdout: true
      )

    assert status == 0, output
    :json.decode(output)
  end

  defp go_args(port, name, args) do
    ["-addr", "127.0.0.1:#{port}", "-ca", @ca, "-case", name] ++ args
  end

  test "binds to port zero and provides peer, local and TLS metadata to the Plug" do
    port = listen()
    assert {:ok, tls} = connect(port)
    assert {:ok, {@loopback, client_port}} = :ssl.sockname(tls)
    assert response(tls) == "https"

    assert_receive {:request, :https, _, %{address: @loopback, port: ^client_port, ssl_cert: nil},
                    %{address: @loopback, port: ^port}, [protocol: :"tlsv1.3"]}
  end

  test "rejects invalid identities before starting a listener" do
    missing = @cert <> ".missing"
    child = Supervisor.child_spec({Bandit, options([certfile: missing], [], %{})}, id: make_ref())

    assert {:error, {{:EXIT, {%RuntimeError{message: message}, _}}, _child}} =
             start_supervised(child)

    assert message =~ "required by SSL's :certfile"
    wrong_key = Path.join(@fixtures, "identity/ec-p384/key.pem")

    assert {:shutdown, {:failed_to_start_child, :listener, :key_mismatch}} =
             start_error([keyfile: wrong_key], [])
  end

  test "rejects unsupported TLS options and ALPN overrides" do
    assert {:shutdown, {:failed_to_start_child, :listener, {:unsupported_option, :verify_fun}}} =
             start_error([], verify_fun: {fn _cert, _event, state -> {:valid, state} end, nil})

    assert {:shutdown, {:failed_to_start_child, :listener, {:unsupported_option, :alpn}}} =
             start_error([], alpn_preferred_protocols: ["custom"])

    assert {:shutdown, {:failed_to_start_child, :listener, {:unsupported_option, :alpn}}} =
             start_error([], teals: [alpn: ["custom"]])
  end

  test "a TLS 1.2 client and a silent TCP client fail without reaching the Plug" do
    port = listen(thousand_island_options: [handshake_timeout: 500])

    assert rejected_handshake(port, versions: [:"tlsv1.2"]) in [
             "peer is incompatible: SupportedVersionsExtensionRequired",
             "peer is incompatible: Tls12NotOfferedOrEnabled",
             "peer is incompatible: Tls12NotOffered"
           ]

    assert {:ok, silent} = :gen_tcp.connect(@loopback, port, [active: false], @timeout)
    assert {:error, :closed} = :gen_tcp.recv(silent, 0, @timeout)
    refute_received {:request, _, _, _, _, _}

    assert {:ok, tls} = connect(port)
    assert response(tls) == "https"
  end

  @tag :tmp_dir
  test "serves a file slice across multiple encrypted chunks", %{tmp_dir: dir} do
    content = :crypto.strong_rand_bytes(200_000)
    path = Path.join(dir, "response")
    File.write!(path, content)
    offset = 173
    length = 160_000
    port = listen([], [], %{file: {path, offset, length}})

    assert {:ok, tls} = connect(port)

    assert response(tls, "GET /file HTTP/1.1\r\nhost: localhost\r\n\r\n") ==
             binary_part(content, offset, length)
  end

  for {opts, expected} <- [
        {[], {:error, :protocol_not_negotiated}},
        {[alpn_advertised_protocols: ["http/1.1"]], {:ok, "http/1.1"}}
      ] do
    test "handles HTTP/1.1 keep-alive with ALPN #{inspect(expected)}" do
      port = listen()
      assert {:ok, tls} = connect(port, unquote(opts))
      expected = unquote(Macro.escape(expected))
      assert :ssl.negotiated_protocol(tls) == expected

      assert response(tls) == "https"
      assert_receive {:request, :https, handler, _, _, _}
      assert response(tls) == "https"
      assert_receive {:request, :https, ^handler, _, _, _}
    end
  end

  @tag :go
  test "negotiates h2 and answers HTTP/2 even when HTTP/1.1 is disabled" do
    port = listen()

    assert %{"protocol" => "HTTP/2.0", "alpn" => "h2", "status" => 200, "body" => "https"} =
             go(port, "https", ["-path", "/"])

    assert_receive {:request, :https, _, _, _, _}

    port = listen(http_1_options: [enabled: false])

    assert %{"protocol" => "HTTP/2.0", "alpn" => "h2", "status" => 200, "body" => "https"} =
             go(port, "https", ["-path", "/"])

    assert_receive {:request, :https, _, _, _, _}

    assert rejected_handshake(port, alpn_advertised_protocols: ["http/1.1"]) ==
             "peer doesn't support any known protocol"

    assert {:ok, tls} = connect(port)
    assert :ok = :ssl.send(tls, @request)
    assert {:error, :closed} = :ssl.recv(tls, 0, @timeout)
    refute_received {:request, _, _, _, _, _}
  end

  test "omits h2 when HTTP/2 is disabled" do
    port = listen(http_2_options: [enabled: false])

    assert rejected_handshake(port, alpn_advertised_protocols: ["h2"]) ==
             "peer doesn't support any known protocol"

    assert {:ok, tls} = connect(port, alpn_advertised_protocols: ["h2", "http/1.1"])
    assert {:ok, "http/1.1"} = :ssl.negotiated_protocol(tls)
    assert response(tls) == "https"

    assert_receive {:request, :https, _, _, _, _}
    assert {:ok, tls} = connect(port)
    assert :ok = :ssl.send(tls, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    assert {:error, :closed} = :ssl.recv(tls, 0, @timeout)
    refute_received {:request, _, _, _, _, _}
  end

  test "reports trusted DER for repeated requests and nil for the separate anonymous peer" do
    port = listen([], teals: [verify: :optional, cacertfile: @ca])
    cert = Path.join(@fixtures, "client/issued/cert.pem")
    [{:Certificate, der, :not_encrypted}] = :public_key.pem_decode(File.read!(cert))

    assert {:ok, tls} =
             connect(port, certfile: cert, keyfile: Path.join(@fixtures, "client/issued/key.pem"))

    assert response(tls) == "https"
    assert_receive {:request, :https, handler, %{ssl_cert: ^der}, _, _}
    assert {:ok, anonymous} = connect(port)
    assert response(anonymous) == "https"
    assert_receive {:request, :https, anonymous_handler, %{ssl_cert: nil}, _, _}
    refute anonymous_handler == handler
    assert response(tls) == "https"
    assert_receive {:request, :https, ^handler, %{ssl_cert: ^der}, _, _}
  end

  test "required verification rejects anonymous and untrusted clients before the Plug" do
    port = listen([], teals: [verify: :required, cacertfile: @ca])

    assert rejected_handshake(port, []) == "peer sent no certificates"

    untrusted = [
      certfile: Path.join(@fixtures, "client/self-signed/cert.pem"),
      keyfile: Path.join(@fixtures, "client/self-signed/key.pem")
    ]

    assert rejected_handshake(port, untrusted) == "invalid peer certificate: UnknownIssuer"

    refute_received {:request, _, _, _, _, _}

    assert {:ok, tls} =
             connect(port,
               certfile: Path.join(@fixtures, "client/issued/cert.pem"),
               keyfile: Path.join(@fixtures, "client/issued/key.pem")
             )

    assert response(tls) == "https"
  end

  for group <- ["X25519MLKEM768", "X25519"] do
    @tag :go
    test "serves HTTPS with #{group}" do
      port = listen(http_2_options: [enabled: false])

      assert %{
               "alpn" => "http/1.1",
               "protocol" => "HTTP/1.1",
               "status" => 200,
               "body" => "https",
               "curve_id" => unquote(group)
             } = go(port, "https", ["-path", "/", "-group", unquote(group)])

      assert_receive {:request, :https, _, _, _, _}
    end
  end

  test "WebSocket exchanges client and server initiated text and binary frames" do
    port = listen()
    assert {:ok, tls} = connect(port)
    assert :ok = :ssl.send(tls, upgrade_request())
    assert :ok = :ssl.setopts(tls, packet: :http_bin)
    assert {:ok, {:http_response, {1, 1}, 101, _}} = :ssl.recv(tls, 0, @timeout)
    assert content_length(tls, nil) == nil
    assert :ok = :ssl.setopts(tls, packet: :raw)
    # Bandit sends 101 before it initializes the WebSocket handler.
    assert_receive {:websocket, handler}, @timeout

    for {opcode, kind, data} <- [{1, :text, "ping"}, {2, :binary, <<0, 255>>}] do
      mask = :crypto.strong_rand_bytes(4)
      size = byte_size(data)
      masked = :crypto.exor(data, binary_part(mask, 0, size))
      assert :ok = :ssl.send(tls, [<<1::1, 0::3, opcode::4, 1::1, size::7>>, mask, masked])

      assert {:ok, <<1::1, 0::3, ^opcode::4, 0::1, ^size::7, ^data::binary>>} =
               :ssl.recv(tls, size + 2, @timeout)

      send(handler, {kind, data})

      assert {:ok, <<1::1, 0::3, ^opcode::4, 0::1, ^size::7, ^data::binary>>} =
               :ssl.recv(tls, size + 2, @timeout)
    end
  end

  defp upgrade_request do
    "GET /ws HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\n" <>
      "upgrade: websocket\r\nsec-websocket-version: 13\r\n" <>
      "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
  end

  @tag :go
  test "WebSocket peers that close at TLS or abort TCP leave no handler waiting" do
    port = listen()

    for {scenario, reason} <- [
          {"upgrade", {:error, :closed}},
          {"upgrade-abort", {:error, :truncated}}
        ] do
      args = ["-websocket", "-path", "/ws"]
      client = Task.async(fn -> go(port, scenario, args) end)
      assert_receive {:websocket, handler}, @timeout
      monitor = Process.monitor(handler)
      assert_receive {:websocket_terminated, ^handler, ^reason}, 2_000
      assert_receive {:DOWN, ^monitor, :process, ^handler, _}, 2_000
      result = Task.await(client, @timeout)
      if scenario == "upgrade", do: assert(result["end"] == "close_notify+fin")
    end

    assert {:ok, tls} = connect(port)
    assert response(tls) == "https"
  end

  @tag :go
  test "a server WebSocket Close frame precedes close_notify" do
    port = listen()
    result = go(port, "upgrade", ["-websocket", "-path", "/ws/close", "-readfirst"])
    frame = <<0x88, 5, 1000::16, "bye">>

    assert result["received"] == byte_size(frame)
    assert result["received_sha256"] == Base.encode16(:crypto.hash(:sha256, frame), case: :lower)
    assert result["end"] == "close_notify+fin"
    assert_receive {:websocket, handler}
    monitor = Process.monitor(handler)
    assert_receive {:DOWN, ^monitor, :process, ^handler, _}, 2_000
  end

  defp accept(start_client) do
    assert {:ok, listener} = Transport.listen(0, ip: @loopback, certfile: @cert, keyfile: @key)
    on_exit(fn -> Transport.close(listener) end)
    assert {:ok, {@loopback, port}} = Transport.sockname(listener)
    client = start_client.(port)
    assert {:ok, accepted} = Transport.accept(listener)
    assert {:ok, socket} = Transport.handshake(accepted, @timeout)
    {socket, client}
  end

  @tag :go
  test "active once transfers pending data before rearming for coalesced data and close" do
    {socket, client} =
      accept(fn port -> Task.async(fn -> go(port, "together", ["-send", "4"]) end) end)

    assert {:ok, [active: false, mode: :binary, packet: 0, nodelay: true]} =
             Transport.getopts(socket, [:active, :mode, :packet, :nodelay])

    assert {:error, :einval} = Transport.getopts(socket, [:unknown])
    assert {:ok, stats} = Transport.getstat(socket)
    assert stats[:recv_oct] > 0

    assert :ok = Transport.setopts(socket, active: :once, buffer: 2)
    # Synchronize with the enqueued message without taking it out of the
    # mailbox that controlling_process is meant to transfer.
    assert wait_for_pending_data(socket, System.monotonic_time(:millisecond) + @timeout)
    assert {:ok, [active: false, buffer: 2]} = Transport.getopts(socket, [:active, :buffer])
    refute_received {:ssl_closed, ^socket}

    owner =
      Task.async(fn ->
        assert_receive {:ssl, ^socket, <<first::binary-size(2)>>}, @timeout
        refute_received {:ssl, ^socket, _}
        assert :ok = Transport.setopts(socket, active: :once)
        assert_receive {:ssl, ^socket, <<last::binary-size(2)>>}, @timeout
        refute_received {:ssl_closed, ^socket}
        assert :ok = Transport.setopts(socket, active: :once)
        assert_receive {:ssl_closed, ^socket}, @timeout
        assert {:error, :closed} = Transport.send(socket, "too late")
        assert :ok = Transport.close(socket)
        first <> last
      end)

    assert :ok = Transport.controlling_process(socket, owner.pid)
    data = Task.await(owner, @timeout)
    result = Task.await(client, @timeout)
    assert result["sent_sha256"] == Base.encode16(:crypto.hash(:sha256, data), case: :lower)
    assert result["end"] == "close_notify+fin"
    refute_received {:ssl, ^socket, _}
  end

  defp wait_for_pending_data(socket, deadline) do
    {:messages, messages} = Process.info(self(), :messages)

    cond do
      Enum.any?(messages, &match?({:ssl, ^socket, _}, &1)) ->
        true

      System.monotonic_time(:millisecond) >= deadline ->
        false

      true ->
        Process.sleep(1)
        wait_for_pending_data(socket, deadline)
    end
  end

  defp accept_corrupt(timing) do
    accept(fn port ->
      args = go_args(port, "corrupt", ["-send", "4", "-corrupt", "tag", timing])

      Port.open({:spawn_executable, GoClient.binary()}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:line, 2_048},
        {:args, args}
      ])
    end)
  end

  defp corrupt_result(client) do
    assert_receive {^client, {:data, {:eol, json}}}, @timeout
    assert_receive {^client, {:exit_status, 0}}, @timeout
    :json.decode(json)
  end

  @tag :go
  test "active once delivers plaintext before a terminal TLS error" do
    {socket, client} = accept_corrupt("-batch")

    assert :ok = Transport.setopts(socket, active: :once)
    assert Port.command(client, "\n")
    monitor = Process.monitor(socket.pid)
    assert_receive {_, ^socket, _} = first, @timeout
    assert {:ssl, ^socket, <<data::binary-size(4)>>} = first
    assert_receive {:ssl_error, ^socket, {:tls, _}}, @timeout
    assert_receive {:DOWN, ^monitor, :process, _, _}, @timeout

    assert corrupt_result(client)["sent_sha256"] ==
             Base.encode16(:crypto.hash(:sha256, data), case: :lower)
  end

  @tag :go
  test "a fatal TLS error during handoff follows the old owner's pending data" do
    {socket, client} = accept_corrupt("-wait")
    pid = socket.pid
    test = self()

    assert :ok = Transport.setopts(socket, active: :once)
    assert wait_for_pending_data(socket, System.monotonic_time(:millisecond) + @timeout)
    assert :ok = Transport.setopts(socket, active: :once)

    owner =
      Task.async(fn ->
        monitor = Process.monitor(pid)
        send(test, {:monitoring, pid})
        assert_receive {_, ^socket, _} = first, @timeout
        assert {:ssl, ^socket, <<data::binary-size(4)>>} = first
        assert_receive {:ssl_error, ^socket, {:tls, _}}, @timeout
        assert_receive {:DOWN, ^monitor, :process, ^pid, :normal}, @timeout
        refute_received {_, ^socket, _}
        data
      end)

    assert_receive {:monitoring, ^pid}, @timeout

    # Pause between the two steps of controlling_process/2. The client's
    # response means Teals has closed TCP while the handoff is still held.
    assert :ok = Connection.controlling_process(pid, owner.pid)
    assert Port.command(client, "\n")
    result = corrupt_result(client)
    assert %{failed: {:tls, _}, buffer: <<>>} = :sys.get_state(pid)

    assert_received {:ssl, ^socket, _} = pending
    assert :ok = Connection.release(pid, [pending])

    data = Task.await(owner, @timeout)
    assert result["sent_sha256"] == Base.encode16(:crypto.hash(:sha256, data), case: :lower)
    refute_received {_, ^socket, _}
  end
end
