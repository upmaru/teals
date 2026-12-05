defmodule Teals.LoadTest do
  # Many connections at once, from the Go client's fleet cases
  # (test/go_client/fleet.go, which also describes the exchanges): memory per
  # connection, handshake load, and a long run of mixed exchanges with
  # half-close in both directions and truncation.
  #
  # Excluded by default: `mise run load` runs them alone, sized by
  # TEALS_LOAD_CONNECTIONS (default 1000) and TEALS_LOAD_SECONDS (default 30).
  # For classical comparisons set GODEBUG=tlsmlkem=0 and TEALS_LOAD_GROUP=X25519.
  # The measurements are printed; the assertions hold them to generous bounds,
  # and long schedules to none on hosts of four cores or more.
  use ExUnit.Case, async: false

  alias Teals.Test.GoClient

  @moduletag :load
  @moduletag timeout: :infinity

  @fixtures Path.expand("../fixtures", __DIR__)
  @kib 1024
  @mib 1024 * 1024

  # Counter indexes.
  @handshakes 1
  @served 2
  @refused 3

  setup_all do
    %{client: GoClient.binary()}
  end

  defp connections, do: env_integer("TEALS_LOAD_CONNECTIONS", 1000)
  defp seconds, do: env_integer("TEALS_LOAD_SECONDS", 30)
  defp expected_group, do: System.get_env("TEALS_LOAD_GROUP", "X25519MLKEM768")

  defp env_integer(name, default) do
    case System.get_env(name) do
      nil -> default
      value -> String.to_integer(value)
    end
  end

  defp identity(name), do: Path.join([@fixtures, "identity", name])

  # A listener whose connections follow the fleet protocol, each served by its
  # own process, as Ranch would. Failures come to the test as messages.
  defp start_server(name) do
    {:ok, listen} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        reuseaddr: true,
        backlog: 1024,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listen)

    {:ok, config} =
      Teals.config(
        certfile: Path.join(identity(name), "cert.pem"),
        keyfile: Path.join(identity(name), "key.pem")
      )

    counters = :counters.new(3, [:write_concurrency])
    test = self()
    acceptor = spawn_link(fn -> accept(listen, config, counters, test) end)
    :ok = :gen_tcp.controlling_process(listen, acceptor)

    on_exit(fn ->
      Process.unlink(acceptor)
      Process.exit(acceptor, :kill)
    end)

    %{port: port, counters: counters, ca: Path.join(identity(name), "cert.pem")}
  end

  defp accept(listen, config, counters, test) do
    {:ok, tcp} = :gen_tcp.accept(listen)
    handler = spawn(fn -> handle(config, counters, test) end)
    :ok = :gen_tcp.controlling_process(tcp, handler)
    send(handler, {:socket, tcp})
    accept(listen, config, counters, test)
  end

  defp handle(config, counters, test) do
    receive do
      {:socket, tcp} ->
        case Teals.handshake(tcp, config, 10_000) do
          {:ok, socket} ->
            :counters.add(counters, @handshakes, 1)

            case serve(socket) do
              :ok -> :counters.add(counters, @served, 1)
              failure -> send(test, {:server_failure, failure})
            end

          {:error, reason} ->
            :counters.add(counters, @refused, 1)
            send(test, {:server_failure, {:handshake, reason}})
        end
    end
  end

  defp serve(socket) do
    case Teals.recv(socket, 9, 120_000) do
      {:ok, <<mode, n::64>>} -> exchange(socket, mode, n)
      other -> {:header, other}
    end
  end

  # Mode 'e': the reply goes after the client's close_notify.
  defp exchange(socket, ?e, n) do
    case read_to_end(socket) do
      {data, ^n, :read_closed} ->
        if n > 0, do: :ok = Teals.send(socket, data)
        Teals.close(socket)

      other ->
        {?e, n, other}
    end
  end

  # Mode 'w': each read is sent back as it arrives.
  defp exchange(socket, ?w, n), do: echo(socket, n, 0)

  # Mode 's': the server closes first, then reads what the client sends after.
  # The client's close_notify then ends both directions: :closed, where TCP
  # ending without it would be :truncated.
  defp exchange(socket, ?s, n) do
    with {:ok, data} <- if(n > 0, do: Teals.recv(socket, n, 60_000), else: {:ok, ""}),
         :ok <- if(n > 0, do: Teals.send(socket, data), else: :ok),
         :ok <- Teals.shutdown(socket, :write),
         {_, 1024, :closed} <- read_to_end(socket) do
      Teals.close(socket)
    else
      other -> {?s, n, other}
    end
  end

  # Mode 'a': TCP ends without close_notify after all the data.
  defp exchange(socket, ?a, n) do
    case read_to_end(socket) do
      {_, ^n, :truncated} -> Teals.close(socket)
      {_, count, reason} -> {?a, n, {count, reason}}
    end
  end

  defp exchange(_socket, mode, n), do: {:mode, mode, n}

  defp echo(socket, n, count) do
    case Teals.recv(socket, 0, 60_000) do
      {:ok, data} ->
        case Teals.send(socket, data) do
          :ok -> echo(socket, n, count + byte_size(data))
          error -> {?w, n, count, error}
        end

      {:error, :read_closed} when count == n ->
        Teals.close(socket)

      other ->
        {?w, n, count, other}
    end
  end

  defp read_to_end(socket, acc \\ [], count \\ 0) do
    case Teals.recv(socket, 0, 60_000) do
      {:ok, data} -> read_to_end(socket, [acc | data], count + byte_size(data))
      {:error, reason} -> {acc, count, reason}
    end
  end

  # Runs a fleet case of the Go client; its port sends lines to the caller.
  defp fleet(client, server, name, args) do
    args =
      ["-addr", "127.0.0.1:#{server.port}", "-ca", server.ca, "-case", name] ++
        Enum.map(args, &to_string/1)

    Port.open({:spawn_executable, client}, [
      :binary,
      :exit_status,
      :stderr_to_stdout,
      line: 64 * @kib,
      args: args
    ])
  end

  defp await_line(port, line, timeout \\ 120_000) do
    receive do
      {^port, {:data, {:eol, ^line}}} -> :ok
      {^port, {:data, {_, other}}} -> flunk("Go client: #{other}")
      {^port, {:exit_status, status}} -> flunk("Go client exited with #{status}")
    after
      timeout -> flunk("no #{inspect(line)} from the Go client")
    end
  end

  # The fleet's JSON summary, its last line.
  defp await_result(port, timeout \\ 600_000) do
    receive do
      {^port, {:data, {:eol, "{" <> _ = line}}} ->
        receive do
          {^port, {:exit_status, 0}} -> :json.decode(line)
        after
          10_000 -> flunk("the Go client did not exit")
        end

      {^port, {:data, {_, other}}} ->
        flunk("Go client: #{other}")

      {^port, {:exit_status, status}} ->
        flunk("Go client exited with #{status}")
    after
      timeout -> flunk("no summary from the Go client")
    end
  end

  defp count(server, index), do: :counters.get(server.counters, index)

  defp wait_for(server, index, n, deadline \\ 60_000) do
    cond do
      count(server, index) >= n ->
        :ok

      deadline <= 0 ->
        failures = server_failures()

        flunk(
          "counter #{index} at #{count(server, index)} of #{n}; #{length(failures)} " <>
            "server failures, the first: #{inspect(Enum.take(failures, 3))}"
        )

      true ->
        Process.sleep(50)
        wait_for(server, index, n, deadline - 50)
    end
  end

  defp server_failures(acc \\ []) do
    receive do
      {:server_failure, failure} -> server_failures([failure | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  # Collects garbage everywhere, then measures the VM. RSS includes what the
  # allocators keep after it is freed; BEAM is what the VM's allocators have
  # handed out; native is what malloc has handed out and not had back, which
  # is mostly rustls (the BEAM's own allocators rarely use malloc).
  defp snapshot do
    for pid <- Process.list(), do: :erlang.garbage_collect(pid)
    Process.sleep(200)

    %{
      rss: rss(),
      native: native(),
      beam: :erlang.memory(:total),
      binary: :erlang.memory(:binary),
      processes: length(Process.list()),
      ports: length(Port.list())
    }
  end

  defp rss do
    {rss, 0} = System.cmd("ps", ["-o", "rss=", "-p", System.pid()])
    String.to_integer(String.trim(rss)) * @kib
  end

  # macOS's heap(1) reports malloc's live bytes; elsewhere this is nil.
  defp native do
    with {:unix, :darwin} <- :os.type(),
         heap when is_binary(heap) <- System.find_executable("heap"),
         {out, 0} <- System.cmd(heap, ["-s", System.pid()], stderr_to_stdout: true),
         [_, bytes] <- Regex.run(~r/All zones: \d+ nodes \((\d+) bytes\)/, out) do
      String.to_integer(bytes)
    else
      _ -> nil
    end
  end

  defp per(from, to, key, n), do: div(to[key] - from[key], n)

  defp ms(us), do: "#{Float.round(us / 1000, 1)} ms"

  defp kib(bytes), do: "#{Float.round(bytes / @kib, 1)} KiB"
  defp mib(bytes), do: "#{Float.round(bytes / @mib, 1)} MiB"

  defp report(title, lines) do
    IO.puts(["\n", title, "\n" | Enum.map(lines, &["  ", &1, "\n"])])
  end

  # Long schedules: a process or port holding a normal scheduler for more than
  # the given milliseconds.
  defp monitor_schedules(ms) do
    previous = :erlang.system_monitor(self(), [{:long_schedule, ms}])
    on_exit(fn -> restore_monitor(previous) end)
    :ok
  end

  defp restore_monitor(:undefined), do: :erlang.system_monitor(:undefined)
  defp restore_monitor({pid, opts}), do: :erlang.system_monitor(pid, opts)

  # A long schedule is measured in wall time, so it holds teals to bounded
  # work on normal schedulers only where the OS leaves the schedulers running.
  # With fewer than four cores, shared by the VM's schedulers and the Go
  # client's threads, it does not: on CI's three-core macOS runner the long
  # run saw a 118 ms slice in a port's input, which runs no teals code, and a
  # 106 ms one in a gen_server, and a VM starved of CPU gives even idle system
  # processes slices of hundreds of milliseconds. There the long schedules
  # are printed and not asserted.
  defp latency_bound? do
    case :erlang.system_info(:logical_processors) do
      cores when is_integer(cores) -> cores >= 4
      :unknown -> true
    end
  end

  defp long_schedules(acc \\ []) do
    receive do
      {:monitor, who, :long_schedule, info} -> long_schedules([{who, info} | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  test "memory per connection, idle and after 64 KiB each way", %{client: client} do
    n = connections()
    server = start_server("ec-p384")
    before = snapshot()

    fleet = fleet(client, server, "hold", ["-conns", n, "-parallel", 50, "-send", 64 * @kib])
    await_line(fleet, "connected")
    wait_for(server, @handshakes, n)
    idle = snapshot()

    Port.command(fleet, "\n")
    await_line(fleet, "echoed")
    busy = snapshot()

    Port.command(fleet, "\n")
    result = await_result(fleet)
    wait_for(server, @served, n)
    Process.sleep(500)
    done = snapshot()

    native = fn to -> if before.native, do: ", native #{kib(per(before, to, :native, n))}" end

    report("#{n} connections (P-384 identity, #{expected_group()}), per connection:", [
      "idle: RSS #{kib(per(before, idle, :rss, n))}, BEAM #{kib(per(before, idle, :beam, n))}" <>
        "#{native.(idle)}",
      "after 64 KiB each way: RSS #{kib(per(before, busy, :rss, n))}, " <>
        "BEAM #{kib(per(before, busy, :beam, n))}#{native.(busy)}",
      "processes #{div(idle.processes - before.processes, n)}, ports " <>
        "#{div(idle.ports - before.ports, n)}",
      "after closing, above the start: RSS #{mib(done.rss - before.rss)}, BEAM " <>
        "#{kib(done.beam - before.beam)}" <>
        if(before.native, do: ", native #{done.native - before.native} B", else: "")
    ])

    assert result["completed"] == n, inspect(result)
    assert result["groups"] == %{expected_group() => n}
    assert server_failures() == []

    # Each connection is its handler, the connection process and its writer,
    # and one TCP port (beside the Go client's port); all are gone once the
    # connections close.
    assert idle.processes - before.processes == 3 * n
    assert idle.ports - before.ports == n + 1
    assert done.processes == before.processes
    assert done.ports == before.ports

    # Generous bounds: rustls's memory is outside BEAM accounting.
    assert per(before, idle, :rss, n) < 128 * @kib
    assert per(before, busy, :rss, n) < 256 * @kib

    # Where it can be read, rustls's memory is small and all freed.
    if before.native do
      assert per(before, idle, :native, n) < 32 * @kib
      assert per(before, busy, :native, n) < 48 * @kib
      assert done.native - before.native < 256 * @kib
    end
  end

  for name <- ["ec-p256", "ec-p384", "rsa2048", "rsa4096"] do
    @name name
    test "handshake load with the #{name} identity", %{client: client} do
      n = connections()
      server = start_server(@name)
      monitor_schedules(100)
      before = snapshot()

      fleet = fleet(client, server, "churn", ["-conns", n, "-parallel", 64, "-send", 1024])
      result = await_result(fleet)
      wait_for(server, @served, n)
      done = snapshot()
      slow = long_schedules()

      report("#{n} handshakes, #{@name} identity, #{expected_group()}, 64 at a time:", [
        "#{round(n / result["seconds"])} connections/s",
        "client handshake time: median #{ms(result["handshake_p50_us"])}, " <>
          "99th percentile #{ms(result["handshake_p99_us"])}, max #{ms(result["handshake_max_us"])}",
        "long schedules over 100 ms: #{length(slow)}"
      ])

      assert result["completed"] == n, inspect(result)
      assert result["groups"] == %{expected_group() => n}
      assert server_failures() == []
      assert count(server, @handshakes) == n
      assert done.processes == before.processes
      assert done.ports == before.ports
      # Nothing held a normal scheduler that long.
      if latency_bound?(), do: assert(slow == [])
    end
  end

  test "long run of mixed exchanges", %{client: client} do
    seconds = seconds()
    server = start_server("ec-p384")
    monitor_schedules(100)
    start = snapshot()

    # A short warm-up first, so the allocators have grown before the
    # baseline.
    args = ["-parallel", 32, "-send", 256 * @kib, "-modes", "ewsa"]
    warm_up = await_result(fleet(client, server, "churn", ["-duration", "5s" | args]))
    wait_for(server, @served, warm_up["completed"])
    warm = snapshot()

    sampler = Task.async(fn -> sample_rss(warm.rss) end)
    fleet = fleet(client, server, "churn", ["-duration", "#{seconds}s" | args])
    result = await_result(fleet, (seconds + 120) * 1000)
    total = warm_up["completed"] + result["completed"]
    wait_for(server, @served, total)
    send(sampler.pid, :stop)
    peak = Task.await(sampler)
    done = snapshot()
    slow = long_schedules()

    report("Long run, #{seconds} s, 32 connections at a time, up to 256 KiB:", [
      "#{result["completed"]} exchanges #{inspect(result["modes"])}, " <>
        "#{round(result["completed"] / result["seconds"])}/s, " <>
        "#{Float.round(result["bytes"] / @mib / result["seconds"], 1)} MiB/s",
      "RSS: #{mib(start.rss)} at start, #{mib(warm.rss)} after warm-up, " <>
        "peak #{mib(peak)}, #{mib(done.rss)} at the end",
      "BEAM: #{mib(warm.beam)} after warm-up, #{mib(done.beam)} at the end",
      if(warm.native,
        do: "native: #{mib(warm.native)} after warm-up, #{mib(done.native)} at the end",
        else: "native: not measured here"
      ),
      "long schedules over 100 ms: #{length(slow)}"
    ])

    assert warm_up["failed"] == 0, inspect(warm_up)
    assert result["failed"] == 0, inspect(result)
    assert warm_up["groups"] == %{expected_group() => warm_up["completed"]}
    assert result["groups"] == %{expected_group() => result["completed"]}
    assert result["completed"] > 0
    assert server_failures() == []
    assert count(server, @handshakes) == total
    assert done.processes == start.processes
    assert done.ports == start.ports
    # Nothing kept across the run: the VM's and malloc's live bytes are back
    # where they were, and RSS has grown by no more than allocator slack (a
    # leak of a closed connection's rustls state, about 6 KiB, would add
    # hundreds of MiB).
    assert done.beam - warm.beam < 8 * @mib
    if warm.native, do: assert(done.native - warm.native < @mib)
    assert done.rss - warm.rss < max(64 * @mib, div(warm.rss, 2))
    if latency_bound?(), do: assert(slow == [])
  end

  defp sample_rss(peak) do
    receive do
      :stop -> peak
    after
      1000 ->
        sample_rss(max(peak, rss()))
    end
  end
end
