# Compares teals with OTP's :ssl as TLS 1.3 servers.
#
#     mise run bench
#
# Both servers run in this VM with the same accept loop and the same
# per-connection protocol (bench/client/main.go); only the TLS calls differ.
# The Go client drives both from its own OS process. Each scenario runs
# BENCH_ROUNDS times (default 5), alternating the servers, and the median is
# reported, memory per idle connection included. CPU is the VM's CPU time per
# operation over the client's timed interval, with scheduler busy-waiting off
# so that it counts work, not spinning.

defmodule Bench do
  @fixtures Path.expand("../test/fixtures/identity", __DIR__)
  @chunk :crypto.strong_rand_bytes(64 * 1024)
  @mib 1024 * 1024

  def env(name, default) do
    case System.get_env(name) do
      nil -> default
      value -> String.to_integer(value)
    end
  end

  def identity(name), do: Path.join(@fixtures, name)

  ## Servers

  def start_server(impl, identity) do
    cert = Path.join(identity, "cert.pem")
    key = Path.join(identity, "key.pem")

    tls =
      case impl do
        :teals ->
          {:ok, config} = Teals.config(certfile: cert, keyfile: key)
          config

        :ssl ->
          [
            certfile: cert,
            keyfile: key,
            versions: [:"tlsv1.3"],
            mode: :binary,
            active: false
          ]
      end

    {:ok, listen} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        reuseaddr: true,
        nodelay: true,
        backlog: 4096,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listen)
    acceptor = spawn(fn -> accept(listen, impl, tls) end)
    :ok = :gen_tcp.controlling_process(listen, acceptor)
    %{port: port, ca: cert, acceptor: acceptor}
  end

  def stop_server(%{acceptor: acceptor}), do: Process.exit(acceptor, :kill)

  defp accept(listen, impl, tls) do
    {:ok, tcp} = :gen_tcp.accept(listen)
    handler = spawn(fn -> handle(impl, tls) end)
    :ok = :gen_tcp.controlling_process(tcp, handler)
    send(handler, {:socket, tcp})
    accept(listen, impl, tls)
  end

  defp handle(impl, tls) do
    receive do
      {:socket, tcp} ->
        case handshake(impl, tcp, tls) do
          {:ok, socket} ->
            serve(impl, socket)
            close(impl, socket)

          {:error, _reason} ->
            :ok
        end
    end
  end

  defp handshake(:teals, tcp, config), do: Teals.handshake(tcp, config, 10_000)
  defp handshake(:ssl, tcp, opts), do: :ssl.handshake(tcp, opts, 10_000)

  defp recv(:teals, s, n), do: Teals.recv(s, n, 600_000)
  defp recv(:ssl, s, n), do: :ssl.recv(s, n, 600_000)
  defp send_data(:teals, s, data), do: Teals.send(s, data)
  defp send_data(:ssl, s, data), do: :ssl.send(s, data)
  defp close(:teals, s), do: Teals.close(s)
  defp close(:ssl, s), do: :ssl.close(s)

  defp serve(impl, socket) do
    case recv(impl, socket, 9) do
      {:ok, <<mode, n::64>>} -> exchange(impl, socket, mode, n)
      _ -> :ok
    end
  end

  defp exchange(impl, s, ?h, _n) do
    send_data(impl, s, <<1>>)
    drain(impl, s)
  end

  defp exchange(impl, s, ?d, n) do
    download(impl, s, n)
    drain(impl, s)
  end

  defp exchange(impl, s, ?u, n) do
    with :ok <- upload(impl, s, n), do: send_data(impl, s, <<1>>)
    drain(impl, s)
  end

  defp exchange(impl, s, ?p, n) do
    case recv(impl, s, n) do
      {:ok, data} ->
        send_data(impl, s, data)
        exchange(impl, s, ?p, n)

      _ ->
        :ok
    end
  end

  defp download(_impl, _s, n) when n <= 0, do: :ok

  defp download(impl, s, n) when n < byte_size(@chunk),
    do: send_data(impl, s, binary_part(@chunk, 0, n))

  defp download(impl, s, n) do
    case send_data(impl, s, @chunk) do
      :ok -> download(impl, s, n - byte_size(@chunk))
      error -> error
    end
  end

  defp upload(_impl, _s, n) when n <= 0, do: :ok

  defp upload(impl, s, n) do
    case recv(impl, s, 0) do
      {:ok, data} -> upload(impl, s, n - byte_size(data))
      error -> error
    end
  end

  # Until the client has gone.
  defp drain(impl, s) do
    case recv(impl, s, 0) do
      {:ok, _} -> drain(impl, s)
      _ -> :ok
    end
  end

  ## Client

  def client do
    out = Path.join([Mix.Project.build_path(), "bench", "bench-client"])

    {output, status} =
      System.cmd(System.find_executable("go"), ["build", "-o", out, "."],
        cd: Path.expand("client", __DIR__),
        env: [{"GOTOOLCHAIN", "local"}, {"CGO_ENABLED", "0"}],
        stderr_to_stdout: true
      )

    if status != 0, do: raise("go build failed:\n" <> output)
    out
  end

  defp client_args(server, args) do
    ["-addr", "127.0.0.1:#{server.port}", "-ca", server.ca] ++ Enum.map(args, &to_string/1)
  end

  # Runs the client to completion; returns its summary and the VM's CPU time
  # over the client's timed interval, which leaves out opening the
  # connections of the transfer and echo scenarios.
  def run(client, server, args) do
    port =
      Port.open({:spawn_executable, client}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        line: 65_536,
        args: client_args(server, args)
      ])

    await_line(port, "ready")
    {_, _} = :erlang.statistics(:runtime)
    Port.command(port, "\n")
    result = await_result(port)
    {_, cpu_ms} = :erlang.statistics(:runtime)
    if result["errors"] > 0, do: raise("client errors: #{inspect(result)}")
    Map.put(result, "cpu_ms", cpu_ms)
  end

  defp await_line(port, line) do
    receive do
      {^port, {:data, {:eol, ^line}}} -> :ok
      {^port, {:data, {_, other}}} -> raise "client: #{other}"
      {^port, {:exit_status, status}} -> raise "client exited with #{status}"
    after
      120_000 -> raise "no #{inspect(line)} from the client"
    end
  end

  defp await_result(port) do
    receive do
      {^port, {:data, {:eol, "{" <> _ = line}}} ->
        receive do
          {^port, {:exit_status, 0}} -> :json.decode(line)
        after
          10_000 -> raise "the client did not exit"
        end

      {^port, {:data, {_, other}}} ->
        raise "client: #{other}"

      {^port, {:exit_status, status}} ->
        raise "client exited with #{status}"
    after
      600_000 -> raise "no summary from the client"
    end
  end

  # Opens n idle connections and measures the VM's growth per connection.
  def hold(client, server, n) do
    before = snapshot()

    port =
      Port.open({:spawn_executable, client}, [
        :binary,
        :exit_status,
        line: 65_536,
        args: client_args(server, ["-mode", "hold", "-conns", n])
      ])

    receive do
      {^port, {:data, {:eol, "connected"}}} -> :ok
    after
      120_000 -> raise "hold: no connections"
    end

    # Let the servers' handshakes finish.
    Process.sleep(1_000)
    held = snapshot()
    Port.command(port, "\n")

    receive do
      {^port, {:exit_status, 0}} -> :ok
    after
      120_000 -> raise "hold: client did not exit"
    end

    Process.sleep(1_000)

    %{
      "beam" => div(held.beam - before.beam, n),
      "native" => held.native && before.native && div(held.native - before.native, n),
      "processes" => (held.processes - before.processes) / n
    }
  end

  # BEAM is what the VM's allocators have handed out; native is what malloc
  # has handed out and not had back (rustls; OTP's :ssl keeps its state in
  # the BEAM), read with macOS's heap(1) and nil elsewhere.
  defp snapshot do
    for pid <- Process.list(), do: :erlang.garbage_collect(pid)
    Process.sleep(200)

    %{
      beam: :erlang.memory(:total),
      native: native(),
      processes: length(Process.list())
    }
  end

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

  ## Scenarios

  def median(values) do
    sorted = Enum.sort(values)
    n = length(sorted)

    if rem(n, 2) == 1,
      do: Enum.at(sorted, div(n, 2)),
      else: (Enum.at(sorted, div(n, 2) - 1) + Enum.at(sorted, div(n, 2))) / 2
  end

  def mib, do: @mib
end

rounds = Bench.env("BENCH_ROUNDS", 5)
handshakes = Bench.env("BENCH_HANDSHAKES", 5_000)
transfer = Bench.env("BENCH_TRANSFER_MIB", 256) * Bench.mib()
held = Bench.env("BENCH_IDLE_CONNECTIONS", 2_000)
pingpong_seconds = Bench.env("BENCH_PINGPONG_SECONDS", 5)

{:ok, _} = Application.ensure_all_started(:ssl)
client = Bench.client()
impls = [:teals, :ssl]

# {name, identity, client args, metric, unit, ops per run}
scenarios = [
  {"Handshakes, ECDSA P-256, 64 concurrent", "ec-p256",
   ["-mode", "handshake", "-conns", handshakes, "-parallel", 64], :rate, "conn/s", handshakes},
  {"Handshakes, RSA 2048, 64 concurrent", "rsa2048",
   ["-mode", "handshake", "-conns", handshakes, "-parallel", 64], :rate, "conn/s", handshakes},
  {"Download, 1 connection", "ec-p256", ["-mode", "download", "-conns", 1, "-size", transfer],
   :throughput, "MiB/s", transfer / Bench.mib()},
  {"Download, 16 connections", "ec-p256",
   ["-mode", "download", "-conns", 16, "-size", div(transfer, 16)], :throughput, "MiB/s",
   transfer / Bench.mib()},
  {"Upload, 1 connection", "ec-p256", ["-mode", "upload", "-conns", 1, "-size", transfer],
   :throughput, "MiB/s", transfer / Bench.mib()},
  {"Upload, 16 connections", "ec-p256",
   ["-mode", "upload", "-conns", 16, "-size", div(transfer, 16)], :throughput, "MiB/s",
   transfer / Bench.mib()},
  {"Echo 64 B, 1 connection", "ec-p256",
   ["-mode", "pingpong", "-conns", 1, "-size", 64, "-duration", "#{pingpong_seconds}s"], :rate,
   "round trips/s", nil},
  {"Echo 64 B, 64 connections", "ec-p256",
   ["-mode", "pingpong", "-conns", 64, "-size", 64, "-duration", "#{pingpong_seconds}s"], :rate,
   "round trips/s", nil}
]

IO.puts(
  "OTP #{System.otp_release()}, #{:erlang.system_info(:schedulers_online)} schedulers, " <>
    "#{List.first(:crypto.info_lib()) |> elem(2)}, #{rounds} rounds\n"
)

# Medians over the rounds, alternating the servers.
memory =
  for _round <- 1..rounds, impl <- impls do
    server = Bench.start_server(impl, Bench.identity("ec-p256"))
    m = Bench.hold(client, server, held)
    Bench.stop_server(server)
    {impl, m}
  end
  |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
  |> Map.new(fn {impl, ms} ->
    median = fn key ->
      case Enum.map(ms, & &1[key]) do
        [nil | _] -> nil
        values -> Bench.median(values)
      end
    end

    {impl, Map.new(["beam", "native", "processes"], &{&1, median.(&1)})}
  end)

IO.puts("Idle connections (#{held}), per connection:")

for impl <- impls do
  m = memory[impl]

  native = if m["native"], do: ", native #{Float.round(m["native"] / 1024, 1)} KiB", else: ""

  IO.puts(
    "  #{impl}: BEAM #{Float.round(m["beam"] / 1024, 1)} KiB#{native}, " <>
      "#{m["processes"]} processes"
  )
end

IO.puts("")

results =
  for {name, identity, args, metric, unit, ops} <- scenarios do
    runs =
      for _round <- 1..rounds, impl <- impls do
        server = Bench.start_server(impl, Bench.identity(identity))
        result = Bench.run(client, server, args)
        Bench.stop_server(server)
        Process.sleep(500)
        {impl, result}
      end

    row =
      Map.new(impls, fn impl ->
        rs = for {^impl, r} <- runs, do: r

        value =
          Bench.median(
            Enum.map(
              rs,
              &(&1["per_second"] / if(metric == :throughput, do: Bench.mib(), else: 1))
            )
          )

        op_count = fn r -> ops || r["ops"] end
        cpu = Bench.median(Enum.map(rs, &(&1["cpu_ms"] * 1000 / op_count.(&1))))
        p50 = Bench.median(Enum.map(rs, & &1["p50_us"]))
        p99 = Bench.median(Enum.map(rs, & &1["p99_us"]))
        first = hd(rs)

        {impl,
         %{
           value: value,
           cpu_us: cpu,
           p50: p50,
           p99: p99,
           cipher: first["cipher"],
           group: first["group"]
         }}
      end)

    t = row.teals
    s = row.ssl

    IO.puts(
      "#{name} (#{t.cipher}, #{t.group} / #{s.cipher}, #{s.group})\n" <>
        "  teals: #{Float.round(t.value * 1.0, 1)} #{unit}, p50 #{t.p50} us, p99 #{t.p99} us, " <>
        "VM CPU #{Float.round(t.cpu_us * 1.0, 1)} us/op\n" <>
        "  ssl:   #{Float.round(s.value * 1.0, 1)} #{unit}, p50 #{s.p50} us, p99 #{s.p99} us, " <>
        "VM CPU #{Float.round(s.cpu_us * 1.0, 1)} us/op\n" <>
        "  teals / ssl: #{Float.round(t.value / s.value, 2)}x\n"
    )

    {name, unit, row}
  end

File.mkdir_p!(Path.join(Mix.Project.build_path(), "bench"))

File.write!(
  Path.join([Mix.Project.build_path(), "bench", "results.term"]),
  :erlang.term_to_binary(%{results: results, memory: memory})
)

IO.puts("| Scenario | teals | :ssl | teals / :ssl | VM CPU per op, teals / :ssl |")
IO.puts("| --- | ---: | ---: | ---: | ---: |")

for {name, unit, %{teals: t, ssl: s}} <- results do
  IO.puts(
    "| #{name} | #{round(t.value)} #{unit} | #{round(s.value)} #{unit} | " <>
      "#{:erlang.float_to_binary(t.value / s.value, decimals: 2)}x | " <>
      "#{:erlang.float_to_binary(t.cpu_us / s.cpu_us, decimals: 2)} |"
  )
end
