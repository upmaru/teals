defmodule Teals.TakeoverTest do
  # Raw takeovers under Cowboy on Teals.Ranch with Teals.Cowboy.StreamHandler,
  # as a gateway relays a hijacked stream: the socket moved to another process
  # or kept by Cowboy's connection process, with the client's close_notify
  # before or after the takeover. The client is Go's crypto/tls
  # (test/go_client, case "upgrade"), which keeps reading after its own
  # close_notify. Also Cowboy's zero linger at close, against OTP's client.
  use ExUnit.Case, async: true

  @moduletag :go
  # Cowboy logs the close_notify that reaches it before a takeover.
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @source Path.expand("../go_client", __DIR__)
  @identity Path.join([@fixtures, "identity", "ec-p256"])
  @mib 1024 * 1024

  defmodule RawHandler do
    # Upgrades to Takeover, as a hijack does.
    def init(req, opts), do: {__MODULE__, req, opts}

    def upgrade(%{pid: pid, streamid: stream} = req, env, __MODULE__, opts) do
      headers = %{"connection" => "Upgrade", "upgrade" => "raw"}
      send(pid, {{pid, stream}, {:switch_protocol, headers, Teals.TakeoverTest.Takeover, opts}})
      {:ok, req, env}
    end
  end

  defmodule Takeover do
    # Runs in Cowboy's connection process. :same serves the session here;
    # :relay moves the socket to a new process, as a relay does, and waits
    # for it.
    def takeover(_parent, _ref, socket, transport, _opts, buffer, %{mode: :same} = opts),
      do: session(socket, transport, buffer, opts)

    def takeover(_parent, _ref, socket, transport, _opts, buffer, %{mode: :relay} = opts) do
      # Linked, so stopping the listener also ends a relay still waiting.
      relay =
        spawn_link(fn ->
          receive do: (:go -> session(socket, transport, buffer, opts))
        end)

      monitor = Process.monitor(relay)
      :ok = transport.controlling_process(socket, relay)
      send(relay, :go)
      receive do: ({:DOWN, ^monitor, _, _, _} -> exit(:normal))
    end

    # Reads to read EOF, reports what arrived, then sends the reply and closes.
    defp session(socket, transport, buffer, opts) do
      received = read(socket, transport, add(stream(), buffer))
      send(opts.test, {:received, received})
      send(opts.test, {:sent, reply(socket, transport, opts.reply, stream())})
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

    defp reply(_socket, _transport, 0, acc), do: digest(acc)

    defp reply(socket, transport, size, acc) do
      data = :crypto.strong_rand_bytes(min(size, 64 * 1024))
      :ok = transport.send(socket, data)
      reply(socket, transport, size - byte_size(data), add(acc, data))
    end

    defp stream, do: {0, :crypto.hash_init(:sha256)}
    defp add({n, hash}, data), do: {n + byte_size(data), :crypto.hash_update(hash, data)}
    defp digest({n, hash}), do: {n, Base.encode16(:crypto.hash_final(hash), case: :lower)}
  end

  defmodule BigHandler do
    # A response larger than one TLS record, sent while the client reads
    # nothing; reports the connection process.
    def init(req, %{test: test, size: size} = opts) do
      send(test, {:connection, req.pid})
      body = :binary.copy("x", size)
      {:ok, :cowboy_req.reply(200, %{}, body, req), opts}
    end
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    go = System.find_executable("go") || flunk("go not found: run the tests through mise")
    # Its own path: Teals.GoClientTest builds the same client concurrently.
    binary = Path.join([Mix.Project.build_path(), "go_client", "takeover", "teals-go-client"])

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

  # Starts a Cowboy listener with the stream handler; returns its port.
  defp listen(protocol_opts \\ %{}, socket_opts \\ []) do
    {:ok, config} =
      Teals.config(
        certfile: Path.join(@identity, "cert.pem"),
        keyfile: Path.join(@identity, "key.pem")
      )

    test = self()
    ref = make_ref()

    dispatch =
      :cowboy_router.compile([
        {:_,
         [
           {"/same", RawHandler, %{mode: :same, test: test, reply: @mib}},
           {"/relay", RawHandler, %{mode: :relay, test: test, reply: @mib}},
           {"/big", BigHandler, %{test: test, size: 500 * 1024}}
         ]}
      ])

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config] ++ socket_opts},
        :cowboy_clear,
        Map.merge(
          %{
            env: %{dispatch: dispatch},
            stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
          },
          protocol_opts
        )
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    :ranch.get_port(ref)
  end

  # Runs the Go client's upgrade case; returns its summary.
  defp upgrade(ctx, port, args) do
    args =
      ["-addr", "127.0.0.1:#{port}", "-ca", Path.join(@identity, "cert.pem"), "-case", "upgrade"] ++
        Enum.map(args, &to_string/1)

    {output, status} = System.cmd(ctx.client, args, stderr_to_stdout: true)
    assert status == 0, "Go client: #{status}\n#{output}"
    output |> String.split("\n", trim: true) |> List.last() |> :json.decode()
  end

  defp sent(result), do: {result["sent"], result["sent_sha256"]}
  defp received(result), do: {result["received"], result["received_sha256"]}

  for mode <- [:relay, :same] do
    describe "a raw takeover kept by #{if mode == :relay, do: "another process", else: "Cowboy's process"}" do
      test "close_notify after the takeover: all data, then the reply", ctx do
        port = listen()
        result = upgrade(ctx, port, ["-path", "/#{unquote(mode)}", "-send", @mib])

        assert_receive {:received, received}, 10_000
        assert_receive {:sent, sent}, 10_000
        assert received == sent(result)
        assert sent == received(result)
        assert result["end"] == "close_notify+fin"
      end

      # Read EOF reaches Cowboy's connection process while it still owns the
      # socket; the owner after the takeover learns of it when it arms.
      for early <- ["separate", "together"] do
        test "close_notify before the response, #{early}: read EOF, then the reply", ctx do
          port = listen()

          result =
            upgrade(ctx, port, ["-path", "/#{unquote(mode)}", "-early", unquote(early)])

          assert_receive {:received, {0, _}}, 10_000
          assert_receive {:sent, sent}, 10_000
          assert sent(result) == {0, :crypto.hash(:sha256, "") |> Base.encode16(case: :lower)}
          assert sent == received(result)
          assert result["end"] == "close_notify+fin"
        end
      end
    end
  end

  # Cowboy sets linger {true, 0} while closing, then exits; the transport
  # ignores it, so the response it queued still arrives in full. The client
  # reads only once the connection has written the response into its own
  # large TCP send buffer and closed TCP; its own small receive buffer leaves
  # most of the response there, where a reset would drop it. Whether a reset
  # comes before the client reads depends on timing, so it runs four times.
  test "Cowboy's zero linger at close keeps the full response" do
    port = listen(%{linger_timeout: 0}, sndbuf: 1024 * 1024)

    opts = [
      :binary,
      active: false,
      verify: :verify_none,
      versions: [:"tlsv1.3"],
      recbuf: 16_384
    ]

    for _run <- 1..4 do
      {:ok, tls} = :ssl.connect(~c"localhost", port, opts, 5000)
      :ok = :ssl.send(tls, "GET /big HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")

      assert_receive {:connection, pid}, 5000
      monitor = Process.monitor(pid)
      assert_receive {:DOWN, ^monitor, :process, ^pid, _reason}, 5000
      Process.sleep(200)

      {response, ending} = read_to_end(tls, "")
      [head, body] = :binary.split(response, "\r\n\r\n")
      assert head =~ "HTTP/1.1 200"
      assert {byte_size(body), ending} == {500 * 1024, :closed}
    end
  end

  defp read_to_end(tls, acc) do
    case :ssl.recv(tls, 0, 5000) do
      {:ok, data} -> read_to_end(tls, acc <> data)
      {:error, reason} -> {acc, reason}
    end
  end
end
