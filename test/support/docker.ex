defmodule Teals.Test.Docker do
  # A scripted Docker engine for Cowboy, and the Docker CLI to drive it, for
  # the tests that run the CLI's hijacked streams through a raw takeover:
  # just enough of the Engine API for exec, run and attach, and dockerd's
  # hijack, whose socket moves to a session process. A session echoes stdin
  # as stdout frames, and only after reading stdin EOF waits 300 ms and
  # writes a last line, so the CLI shows that line only if output written
  # after its EOF reaches it.
  @moduledoc false

  import ExUnit.Assertions

  defmodule Engine do
    @moduledoc false
    # The Engine API, in request processes. State lives in an ETS table made
    # by Teals.Test.Docker.table/1: each exec's AttachStdin, and which
    # sessions have finished.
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
      send(pid, {{pid, stream}, {:switch_protocol, headers, Teals.Test.Docker.Session, session}})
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
    @moduledoc false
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
      hold(session.table)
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

    # With {:hold, test} in the table, reports the session to the test and
    # waits for its :go before reading, so other traffic can run while the
    # session is certainly open.
    defp hold(table) do
      case :ets.lookup(table, :hold) do
        [{:hold, test}] ->
          send(test, {:session, self()})
          receive do: (:go -> :ok)

        [] ->
          :ok
      end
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

  @doc false
  # The engine's state table, which reports unknown requests to `test`.
  def table(test) do
    table = :ets.new(:engine, [:public])
    :ets.insert(table, {:test, test})
    table
  end

  @doc false
  # The CLI's environment for a listener on `port` with `identity`: the
  # server's own certificate as its CA, and the `client` certificate.
  def env(port, dir, identity, client) do
    certs = Path.join(dir, "certs")
    File.mkdir_p!(certs)
    File.cp!(Path.join(identity, "cert.pem"), Path.join(certs, "ca.pem"))
    File.cp!(Path.join(client, "cert.pem"), Path.join(certs, "cert.pem"))
    File.cp!(Path.join(client, "key.pem"), Path.join(certs, "key.pem"))

    [
      {"DOCKER_HOST", "tcp://127.0.0.1:#{port}"},
      {"DOCKER_TLS_VERIFY", "1"},
      {"DOCKER_CERT_PATH", certs},
      {"DOCKER_CONFIG", Path.join(dir, "config")},
      {"DOCKER_CONTEXT", nil}
    ]
  end

  @script ~S(in="$1" err="$2"; shift 2; docker "$@" < "$in" 2> "$err")

  @doc false
  # Runs `docker args` in `env` with stdin from `input` (or none), using
  # files in `dir`; returns its exit status, stdout and stderr. The calling
  # test must own the engine's table.
  def run(env, dir, args, input \\ nil) do
    stderr = Path.join(dir, "stderr-#{System.unique_integer([:positive])}")

    stdin =
      if input do
        path = Path.join(dir, "stdin-#{System.unique_integer([:positive])}")
        File.write!(path, input)
        path
      else
        "/dev/null"
      end

    task =
      Task.async(fn ->
        System.cmd("sh", ["-c", @script, "sh", stdin, stderr | args], env: env)
      end)

    {stdout, status} = Task.await(task, 60_000)
    refute_received {:unknown, _, _}
    {status, stdout, File.read!(stderr)}
  end

  @doc false
  # The session's last line after `input` on stdin.
  def done(input) do
    digest = Base.encode16(:crypto.hash(:sha256, input), case: :lower)
    "done #{byte_size(input)} #{binary_part(digest, 0, 16)}\n"
  end
end
