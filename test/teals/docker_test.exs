defmodule Teals.DockerTest do
  # The Docker CLI's hijacked streams through a raw takeover, the cases of
  # gate task 1.1 as regression tests. A Cowboy listener on Teals.Ranch, with
  # Teals.Cowboy.StreamHandler, serves a scripted engine: just enough of the
  # Engine API for exec, run and attach, and dockerd's hijack, whose socket
  # moves to a session process. A session echoes stdin as stdout frames, and
  # only after reading stdin EOF waits 300 ms and writes a last line, so the
  # CLI shows that line only if output written after its EOF reaches it.
  # Excluded where the Docker CLI is not installed.
  use ExUnit.Case, async: true

  @moduletag :docker
  @moduletag :tmp_dir
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  # Like the gateway's default identity: self-signed ECDSA P-384.
  @identity Path.join([@fixtures, "identity", "ec-p384"])
  @client Path.join([@fixtures, "client", "self-signed"])

  defmodule Engine do
    # The Engine API, in request processes. State lives in the test's ETS
    # table: each exec's AttachStdin, and which sessions have finished.
    def init(req, table) do
      path = Regex.replace(~r"^/v\d+\.\d+", :cowboy_req.path(req), "")
      parts = String.split(path, "/", trim: true)
      {body, req} = body(req)
      route(:cowboy_req.method(req), parts, body, req, table)
    end

    defp route(_method, ["_ping"], _body, req, table), do: reply(req, 200, "OK", table)

    defp route("GET", ["version"], _body, req, table) do
      json(req, 200, table, %{
        "ApiVersion" => "1.47",
        "MinAPIVersion" => "1.24",
        "Version" => "29.0.0-teals-test",
        "Os" => "linux",
        "Arch" => "amd64"
      })
    end

    defp route("POST", ["containers", "create"], _body, req, table),
      do: json(req, 201, table, %{"Id" => "run", "Warnings" => []})

    defp route("GET", ["containers", id, "json"], _body, req, table) do
      json(req, 200, table, %{
        "Id" => id,
        "Name" => "/" <> id,
        "Image" => "test",
        "State" => %{"Status" => "running", "Running" => true, "ExitCode" => 0},
        "Config" => %{"Tty" => false, "OpenStdin" => true, "AttachStdin" => true},
        "HostConfig" => %{}
      })
    end

    defp route("POST", ["containers", id, "exec"], body, req, table) do
      stdin = Map.get(:json.decode(body), "AttachStdin", false)
      :ets.insert(table, {{:stdin, "exec-" <> id}, stdin})
      json(req, 201, table, %{"Id" => "exec-" <> id})
    end

    defp route("POST", ["exec", id, "start"], _body, req, table) do
      [{_, stdin}] = :ets.lookup(table, {:stdin, id})
      hijack(req, table, id, stdin)
    end

    defp route("GET", ["exec", id, "json"], _body, req, table) do
      json(req, 200, table, %{
        "ID" => id,
        "Running" => false,
        "ExitCode" => 0,
        "ProcessConfig" => %{"tty" => false}
      })
    end

    defp route("POST", ["containers", id, "attach"], _body, req, table) do
      stdin = :cowboy_req.match_qs([{:stdin, [], "0"}], req).stdin in ["1", "true"]
      hijack(req, table, id, stdin)
    end

    defp route("POST", ["containers", _id, "start"], _body, req, table),
      do: reply(req, 204, "", table)

    # As dockerd does, the headers go at once and the body when the
    # container's session has finished: the CLI attaches only after the
    # headers.
    defp route("POST", ["containers", id, "wait"], _body, req, table) do
      req = :cowboy_req.stream_reply(200, %{"api-version" => "1.47"}, req)
      :ok = finished(table, id, 300)
      :ok = :cowboy_req.stream_body(:json.encode(%{"StatusCode" => 0}), :fin, req)
      {:ok, req, table}
    end

    defp route("DELETE", ["containers", _id], _body, req, table), do: reply(req, 204, "", table)

    defp route(method, parts, _body, req, table) do
      [{:test, test}] = :ets.lookup(table, :test)
      send(test, {:unknown, method, parts})
      json(req, 404, table, %{"message" => "unknown"})
    end

    defp finished(_table, _id, 0), do: :timeout

    defp finished(table, id, tries) do
      if :ets.member(table, {:finished, id}) do
        :ok
      else
        Process.sleep(50)
        finished(table, id, tries - 1)
      end
    end

    # dockerd's hijack: a 101, then multiplexed frames on the raw stream.
    defp hijack(%{pid: pid, streamid: stream} = req, table, id, stdin) do
      headers = %{
        "content-type" => "application/vnd.docker.multiplexed-stream",
        "connection" => "Upgrade",
        "upgrade" => "tcp"
      }

      session = %{table: table, id: id, stdin: stdin}
      send(pid, {{pid, stream}, {:switch_protocol, headers, Teals.DockerTest.Session, session}})
      {:ok, req, table}
    end

    defp body(req, acc \\ "") do
      case :cowboy_req.read_body(req) do
        {:ok, data, req} -> {acc <> data, req}
        {:more, data, req} -> body(req, acc <> data)
      end
    end

    defp json(req, status, table, term),
      do: reply(req, status, IO.iodata_to_binary(:json.encode(term)), table)

    defp reply(req, status, body, table) do
      headers = %{"api-version" => "1.47", "ostype" => "linux", "content-type" => "text/plain"}
      {:ok, :cowboy_req.reply(status, headers, body, req), table}
    end
  end

  defmodule Session do
    # In Cowboy's connection process: moves the socket to a session process,
    # as a relay does, and waits for it.
    def takeover(_parent, _ref, socket, transport, _opts, buffer, session) do
      # Linked, so stopping the listener also ends a session still waiting.
      pid = spawn_link(fn -> receive do: (:go -> run(socket, transport, buffer, session)) end)
      monitor = Process.monitor(pid)
      :ok = transport.controlling_process(socket, pid)
      send(pid, :go)
      receive do: ({:DOWN, ^monitor, _, _, _} -> exit(:normal))
    end

    defp run(socket, transport, buffer, session) do
      hash = :crypto.hash_init(:sha256)
      state = echo(socket, transport, buffer, {0, hash})
      {state, eof} = read(socket, transport, state, session.stdin)
      Process.sleep(300)

      # With stdin, the done line only after read EOF: without it the
      # output differs and the test fails.
      line =
        case {session.stdin, eof} do
          {true, true} ->
            {n, hash} = state
            digest = Base.encode16(:crypto.hash_final(hash), case: :lower)
            "done #{n} #{binary_part(digest, 0, 16)}\n"

          {true, false} ->
            "no read EOF after #{elem(state, 0)} bytes\n"

          {false, eof} ->
            "hello (client EOF before output: #{eof})\n"
        end

      :ok = frame(socket, transport, line)
      transport.close(socket)
      :ets.insert(session.table, {{:finished, session.id}, true})
    end

    # Reads to read EOF, echoing; without stdin, waits up to 2 s for it.
    defp read(socket, transport, state, stdin) do
      :ok = transport.setopts(socket, active: :once)

      receive do
        {:teals, ^socket, data} ->
          read(socket, transport, echo(socket, transport, data, state), stdin)

        {:teals_read_closed, ^socket} ->
          {state, true}
      after
        if(stdin, do: 30_000, else: 2000) -> {state, false}
      end
    end

    defp echo(_socket, _transport, "", state), do: state

    defp echo(socket, transport, data, {n, hash}) do
      :ok = frame(socket, transport, data)
      {n + byte_size(data), :crypto.hash_update(hash, data)}
    end

    # A stdout frame.
    defp frame(socket, transport, data),
      do: transport.send(socket, [<<1, 0, 0, 0, byte_size(data)::32>>, data])
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    :ok
  end

  setup %{tmp_dir: dir} do
    {:ok, config} =
      Teals.config(
        certfile: Path.join(@identity, "cert.pem"),
        keyfile: Path.join(@identity, "key.pem"),
        verify: :request,
        alpn: ["http/1.1"]
      )

    table = :ets.new(:engine, [:public])
    :ets.insert(table, {:test, self()})
    ref = make_ref()
    dispatch = :cowboy_router.compile([{:_, [{:_, Engine, table}]}])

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

    # The CLI's TLS settings: the server's own certificate as its CA, and a
    # self-signed client certificate.
    certs = Path.join(dir, "certs")
    File.mkdir_p!(certs)
    File.cp!(Path.join(@identity, "cert.pem"), Path.join(certs, "ca.pem"))
    File.cp!(Path.join(@client, "cert.pem"), Path.join(certs, "cert.pem"))
    File.cp!(Path.join(@client, "key.pem"), Path.join(certs, "key.pem"))

    env = [
      {"DOCKER_HOST", "tcp://127.0.0.1:#{:ranch.get_port(ref)}"},
      {"DOCKER_TLS_VERIFY", "1"},
      {"DOCKER_CERT_PATH", certs},
      {"DOCKER_CONFIG", Path.join(dir, "config")},
      {"DOCKER_CONTEXT", nil}
    ]

    %{env: env, dir: dir}
  end

  @script ~S(in="$1" err="$2"; shift 2; docker "$@" < "$in" 2> "$err")

  # Runs `docker args` with stdin from `input` (or none); returns its exit
  # status, stdout and stderr.
  defp docker(ctx, args, input \\ nil) do
    stderr = Path.join(ctx.dir, "stderr")

    stdin =
      if input do
        path = Path.join(ctx.dir, "stdin")
        File.write!(path, input)
        path
      else
        "/dev/null"
      end

    task =
      Task.async(fn ->
        System.cmd("sh", ["-c", @script, "sh", stdin, stderr | args], env: ctx.env)
      end)

    {stdout, status} = Task.await(task, 60_000)
    refute_received {:unknown, _, _}
    {status, stdout, File.read!(stderr)}
  end

  defp done(input) do
    digest = Base.encode16(:crypto.hash(:sha256, input), case: :lower)
    "done #{byte_size(input)} #{binary_part(digest, 0, 16)}\n"
  end

  @hello "hello (client EOF before output: true)\n"

  test "exec -i with redirected stdin, three times", ctx do
    for _run <- 1..3 do
      input = "hello world\n"

      assert {0, output, _} =
               docker(ctx, ["exec", "-i", "c", "sh", "-c", "cat; echo done"], input)

      assert output == input <> done(input)
    end
  end

  test "exec -i with 1 MiB of stdin", ctx do
    input = :crypto.strong_rand_bytes(1024 * 1024)
    assert {0, output, _} = docker(ctx, ["exec", "-i", "c", "sha256sum"], input)
    assert output == input <> done(input)
  end

  test "exec without stdin", ctx do
    assert {0, @hello, _} = docker(ctx, ["exec", "c", "echo", "hi"])
  end

  test "run -i with redirected stdin", ctx do
    input = "hello world\n"
    assert {0, output, _} = docker(ctx, ["run", "-i", "--rm", "test", "cat"], input)
    assert output == input <> done(input)
  end

  test "run without stdin", ctx do
    assert {0, @hello, _} = docker(ctx, ["run", "--rm", "test", "echo", "hi"])
  end

  test "attach with redirected stdin", ctx do
    input = "hello world\n"
    assert {0, output, _} = docker(ctx, ["attach", "c"], input)
    assert output == input <> done(input)
  end
end
