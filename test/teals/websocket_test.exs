defmodule Teals.WebSocketTest do
  # cowboy_websocket through Plug, on Teals.Ranch with and without
  # Teals.Cowboy.StreamHandler: frames both ways across a pause, the client
  # certificate on the upgrade request, the client's close_notify after and
  # before the takeover, and the server's Close frame. OTP's client speaks
  # WebSocket framing written here; Go's (test/go_client, case "upgrade")
  # checks that close_notify follows the server's Close frame.
  use ExUnit.Case, async: true

  @moduletag :go
  # Cowboy logs the close_notify that reaches it before a takeover.
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @source Path.expand("../go_client", __DIR__)
  @identity Path.join([@fixtures, "identity", "ec-p256"])
  @client Path.join([@fixtures, "identity", "ec-p384"])

  defmodule Upgrade do
    # A Plug that reports the upgrade request's certificate and upgrades to
    # Handler; the path's last segment is the handler's mode. With :held it
    # first waits until the connection has read the client's close_notify.
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(conn, %{test: test}) do
      send(test, {:peer_cert, Plug.Conn.get_peer_data(conn).ssl_cert})
      mode = String.to_existing_atom(List.last(conn.path_info))
      if mode == :held, do: await_read_eof(conn)
      state = %{test: test, mode: mode, count: 0}

      Plug.Conn.upgrade_adapter(
        conn,
        :websocket,
        {Teals.WebSocketTest.Handler, state, %{idle_timeout: :infinity}}
      )
    end

    # Teals.Ranch keeps the socket in Cowboy's connection process; its
    # connection process records read EOF in its state.
    defp await_read_eof(%{adapter: {_, %{pid: pid}}} = conn) do
      {:dictionary, dictionary} = Process.info(pid, :dictionary)
      {%Teals.Socket{pid: connection}, _cert} = dictionary[Teals.Ranch]

      unless :sys.get_state(connection).read == :read_closed do
        Process.sleep(10)
        await_read_eof(conn)
      end
    end
  end

  defmodule Handler do
    # :echo and :held echo each frame; :pause echoes too, pausing input after
    # the 50th frame until the test sends :resume; :close closes at once.
    @pause_at 50

    def websocket_init(%{mode: :close} = state), do: {[{:close, 1000, "bye"}], state}

    def websocket_init(state) do
      send(state.test, {:websocket, self()})
      {[], state}
    end

    def websocket_handle({kind, data}, state) when kind in [:text, :binary] do
      state = %{state | count: state.count + 1}

      if state.mode == :pause and state.count == @pause_at do
        send(state.test, {:paused, self()})
        {[{kind, data}, {:active, false}], state}
      else
        {[{kind, data}], state}
      end
    end

    def websocket_handle(_frame, state), do: {[], state}

    def websocket_info(:resume, state) do
      send(state.test, {:resumed, state.count})
      {[{:active, true}], state}
    end

    def websocket_info(info, state) do
      send(state.test, {:websocket_info, info})
      {[], state}
    end

    def terminate(reason, _req, state) do
      send(state.test, {:terminate, reason})
      :ok
    end
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    go = System.find_executable("go") || flunk("go not found: run the tests through mise")
    # Its own path: other test modules build the same client concurrently.
    binary = Path.join([Mix.Project.build_path(), "go_client", "websocket", "teals-go-client"])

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

  # Starts a Cowboy listener, with the stream handler unless `handler` is
  # false; returns its port.
  defp listen(handler \\ true) do
    {:ok, config} =
      Teals.config(
        certfile: Path.join(@identity, "cert.pem"),
        keyfile: Path.join(@identity, "key.pem"),
        verify: :request
      )

    ref = make_ref()

    dispatch =
      :cowboy_router.compile([
        {:_, [{"/ws/:mode", Plug.Cowboy.Handler, {Upgrade, %{test: self()}}}]}
      ])

    protocol_opts = %{env: %{dispatch: dispatch}}

    protocol_opts =
      if handler,
        do:
          Map.put(protocol_opts, :stream_handlers, [Teals.Cowboy.StreamHandler, :cowboy_stream_h]),
        else: protocol_opts

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config]},
        :cowboy_clear,
        protocol_opts
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    :ranch.get_port(ref)
  end

  defp connect(port, opts) do
    base = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]
    {:ok, tls} = :ssl.connect(~c"localhost", port, base ++ opts, 5000)
    tls
  end

  defp upgrade_request(mode) do
    "GET /ws/#{mode} HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\n" <>
      "upgrade: websocket\r\nsec-websocket-version: 13\r\n" <>
      "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
  end

  # Opens a WebSocket; returns the client socket and any bytes read after
  # the 101 response.
  defp open(port, mode, opts \\ []) do
    tls = connect(port, opts)
    :ok = :ssl.send(tls, upgrade_request(mode))
    {head, rest} = head(tls, "")
    assert head =~ "HTTP/1.1 101 "
    {tls, rest}
  end

  defp head(tls, acc) do
    case :binary.split(acc, "\r\n\r\n") do
      [head, rest] ->
        {head, rest}

      [_] ->
        {:ok, data} = :ssl.recv(tls, 0, 5000)
        head(tls, acc <> data)
    end
  end

  # A client frame, masked.
  defp frame(opcode, payload) do
    mask = :crypto.strong_rand_bytes(4)
    size = byte_size(payload)

    length =
      cond do
        size < 126 -> <<1::1, size::7>>
        size < 65_536 -> <<1::1, 126::7, size::16>>
        true -> <<1::1, 127::7, size::64>>
      end

    key = binary_part(:binary.copy(mask, div(size, 4) + 1), 0, size)
    [<<1::1, 0::3, opcode::4>>, length, mask, :crypto.exor(payload, key)]
  end

  # Reads n server frames; returns them as {opcode, payload}.
  defp frames(tls, n, buffer), do: tls |> take(n, buffer, []) |> elem(0)

  # Reads n server frames; returns them and the bytes read after them.
  defp take(_tls, 0, buffer, acc), do: {Enum.reverse(acc), buffer}

  defp take(tls, n, buffer, acc) do
    case parse(buffer) do
      {:ok, frame, rest} ->
        take(tls, n - 1, rest, [frame | acc])

      :more ->
        {:ok, data} = :ssl.recv(tls, 0, 5000)
        take(tls, n, buffer <> data, acc)
    end
  end

  # Sends frames from another process, as the reader may need to read the
  # echoes before all have gone.
  defp send_frames(tls, frames),
    do: Task.async(fn -> for {op, data} <- frames, do: :ok = :ssl.send(tls, frame(op, data)) end)

  defp parse(
         <<_fin::1, _::3, opcode::4, 0::1, 126::7, size::16, payload::binary-size(size),
           rest::binary>>
       ),
       do: {:ok, {opcode, payload}, rest}

  defp parse(
         <<_fin::1, _::3, opcode::4, 0::1, 127::7, size::64, payload::binary-size(size),
           rest::binary>>
       ),
       do: {:ok, {opcode, payload}, rest}

  defp parse(
         <<_fin::1, _::3, opcode::4, 0::1, size::7, payload::binary-size(size), rest::binary>>
       )
       when size < 126,
       do: {:ok, {opcode, payload}, rest}

  defp parse(_buffer), do: :more

  @text 1
  @binary 2

  test "frames both ways keep their order, and wait while input is paused" do
    port = listen()
    {tls, rest} = open(port, :pause)

    sent =
      for i <- 1..200 do
        if rem(i, 2) == 0,
          do: {@binary, :crypto.strong_rand_bytes(rem(i * 997, 20_000))},
          else: {@text, "frame #{i}"}
      end

    {first, later} = Enum.split(sent, 50)
    sender = send_frames(tls, first)
    assert take(tls, 50, rest, []) == {first, ""}
    Task.await(sender)
    assert_receive {:paused, handler}, 5000

    # Paused after the 50th frame: none of the later frames is echoed.
    sender = send_frames(tls, later)
    assert :ssl.recv(tls, 0, 500) == {:error, :timeout}

    send(handler, :resume)
    assert_receive {:resumed, 50}, 5000
    assert frames(tls, 150, "") == later
    Task.await(sender)
  end

  test "the upgrade request through Plug reports the client certificate" do
    port = listen()

    {tls, rest} =
      open(port, :echo,
        certfile: Path.join(@client, "cert.pem"),
        keyfile: Path.join(@client, "key.pem")
      )

    [{:Certificate, der, _} | _] =
      :public_key.pem_decode(File.read!(Path.join(@client, "cert.pem")))

    assert_received {:peer_cert, ^der}
    :ok = :ssl.send(tls, frame(@text, "hi"))
    assert frames(tls, 1, rest) == [{@text, "hi"}]
  end

  # OTP's client sends close_notify on close (its shutdown(:write) sends a
  # bare TCP FIN), then waits for ours.
  test "close_notify without a Close frame ends the WebSocket as closed" do
    port = listen()
    {tls, rest} = open(port, :echo)
    :ok = :ssl.send(tls, frame(@text, "hi"))
    assert frames(tls, 1, rest) == [{@text, "hi"}]

    closing = Task.async(fn -> :ssl.close(tls) end)

    assert_receive {:terminate, {:error, :closed}}, 5000
    # Our close_notify came back, so the connection closed.
    assert Task.await(closing) == :ok
    refute_received {:websocket_info, _}
  end

  # The request and close_notify share a TCP write, and the Plug upgrades
  # only once the connection has read close_notify, so read EOF comes before
  # the switch. The stream handler's half_close: false then ends writing at
  # once, Cowboy's 101 response fails to send and Cowboy ends the
  # connection: no WebSocket starts, as on :ssl, where Cowboy ends the
  # connection on the closed message.
  test "close_notify before the switch: the connection closes, no WebSocket starts", ctx do
    port = listen()

    args =
      ["-addr", "127.0.0.1:#{port}", "-ca", Path.join(@identity, "cert.pem")] ++
        ["-case", "upgrade", "-path", "/ws/held", "-websocket", "-early", "together"]

    {output, status} = System.cmd(ctx.client, args, stderr_to_stdout: true)
    assert {status, output} == {1, "error: reading the response head: EOF (\"\")\n"}

    assert_received {:peer_cert, nil}
    refute_receive {:websocket, _}, 500
    refute_received {:terminate, _}
  end

  test "the server's Close frame reaches the client before close_notify", ctx do
    port = listen()

    args =
      ["-addr", "127.0.0.1:#{port}", "-ca", Path.join(@identity, "cert.pem")] ++
        ["-case", "upgrade", "-path", "/ws/close", "-websocket", "-readfirst"]

    {output, status} = System.cmd(ctx.client, args, stderr_to_stdout: true)
    assert status == 0, "Go client: #{status}\n#{output}"
    result = output |> String.split("\n", trim: true) |> List.last() |> :json.decode()

    close = <<1::1, 0::3, 8::4, 0::1, 5::7, 1000::16, "bye">>
    sha = Base.encode16(:crypto.hash(:sha256, close), case: :lower)
    assert {result["received"], result["received_sha256"]} == {byte_size(close), sha}
    assert result["end"] == "close_notify+fin"
  end

  # As documented: without the handler the WebSocket keeps half-close, and
  # its handler gets read EOF as a message.
  test "without the stream handler, close_notify reaches websocket_info/2" do
    port = listen(false)
    {tls, rest} = open(port, :echo)
    :ok = :ssl.send(tls, frame(@text, "hi"))
    assert frames(tls, 1, rest) == [{@text, "hi"}]
    assert_received {:peer_cert, nil}

    {:ok, _} = Task.start(fn -> :ssl.close(tls) end)

    assert_receive {:websocket_info, {:teals_read_closed, %Teals.Socket{}}}, 5000
    refute_receive {:terminate, _}, 500
  end
end
