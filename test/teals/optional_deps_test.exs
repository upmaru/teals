defmodule Teals.OptionalDepsTest do
  # The library built and used in a VM without its optional dependencies:
  # the modules that need them compile to nothing, without diagnostics, and a
  # handshake still works.
  #
  # Not async: each test starts a VM of its own and compiles in it, which
  # competes for the CPU with timing-bound tests on CI runners, and the async
  # tests beside it once kept its handshake past its 5 s timeout (an ASan run
  # on Ubuntu). They run after the async tests, alone.
  use ExUnit.Case, async: false

  @fixtures Path.expand("../fixtures", __DIR__)

  describe "optional dependencies" do
    @cowboy_apps ~w(cowboy cowlib cowboy_telemetry plug_cowboy)

    test "without the web server dependencies, the core still compiles and handshakes" do
      assert without(
               ~w(ranch bandit thousand_island) ++ @cowboy_apps,
               ["Elixir.Teals.Ranch", "Elixir.Teals.Cowboy", "Elixir.Teals.ThousandIsland"]
             ) =~ "ranch: false, cowboy: false, thousand_island: false, ok"
    end

    test "without Ranch, the transport and the stream handler are left out" do
      assert without(~w(ranch) ++ @cowboy_apps, ["Elixir.Teals.Ranch", "Elixir.Teals.Cowboy"]) =~
               "ranch: false, cowboy: false, thousand_island: true, ok"
    end

    test "with Ranch but without Cowboy, only the stream handler is left out" do
      assert without(@cowboy_apps, ["Elixir.Teals.Cowboy"]) =~
               "ranch: true, cowboy: false, thousand_island: true, ok"
    end
  end

  # Runs optional_script/0 on this build's :teals less the modules named by
  # `prefixes`, and its dependencies less `apps`; returns its output.
  defp without(apps, prefixes) do
    dir = Path.join(System.tmp_dir!(), "teals-optional-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    build = Path.dirname(Application.app_dir(:teals))
    ebin = Path.join([dir, "teals", "ebin"])
    File.mkdir_p!(ebin)

    for file <- File.ls!(Path.join([build, "teals", "ebin"])),
        not String.starts_with?(file, prefixes),
        do: File.cp!(Path.join([build, "teals", "ebin", file]), Path.join(ebin, file))

    File.ln_s!(Path.join([build, "teals", "priv"]), Path.join([dir, "teals", "priv"]))

    paths =
      for app <- File.ls!(build), app not in ["teals" | apps] do
        ["-pa", Path.join([build, app, "ebin"])]
      end

    script = Path.join(dir, "check.exs")
    File.write!(script, optional_script())
    lib = Path.expand("../../lib/teals", __DIR__)

    {output, status} =
      System.cmd(
        System.find_executable("elixir"),
        List.flatten(paths) ++ ["-pa", ebin, script, @fixtures, lib],
        stderr_to_stdout: true
      )

    assert status == 0, output
    output
  end

  defp optional_script do
    ~S"""
    [fixtures, lib] = System.argv()
    ranch = Code.ensure_loaded?(:ranch_transport)
    cowboy = Code.ensure_loaded?(:cowboy_stream)
    island = Code.ensure_loaded?(ThousandIsland.Transport)
    ^ranch = Code.ensure_loaded?(Teals.Ranch)
    ^cowboy = Code.ensure_loaded?(Teals.Cowboy.StreamHandler)
    ^island = Code.ensure_loaded?(Teals.ThousandIsland)

    # Each module whose dependency is missing compiles to nothing.
    sources =
      [
        {ranch, "ranch.ex"},
        {cowboy, "cowboy/stream_handler.ex"},
        {island, "thousand_island.ex"}
      ]
      |> Enum.reject(&elem(&1, 0))
      |> Enum.map(&Path.join(lib, elem(&1, 1)))

    for source <- sources do
      {[], []} = Code.with_diagnostics(fn -> Code.compile_file(source) end)
    end

    ^ranch = Code.ensure_loaded?(Teals.Ranch)
    ^cowboy = Code.ensure_loaded?(Teals.Cowboy.StreamHandler)
    ^island = Code.ensure_loaded?(Teals.ThousandIsland)

    {:ok, _} = Application.ensure_all_started(:ssl)
    identity = Path.join([fixtures, "identity", "ec-p256"])

    {:ok, config} =
      Teals.config(
        certfile: Path.join(identity, "cert.pem"),
        keyfile: Path.join(identity, "key.pem")
      )

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listen)

    client =
      Task.async(fn ->
        {:ok, tls} =
          :ssl.connect(~c"localhost", port, [:binary, active: false, verify: :verify_none], 5000)

        :ssl.recv(tls, 2, 5000)
      end)

    {:ok, tcp} = :gen_tcp.accept(listen, 5000)
    {:ok, socket} = Teals.handshake(tcp, config, 5000)
    :ok = Teals.send(socket, "ok")
    {:ok, "ok"} = Task.await(client)
    IO.puts("ranch: #{ranch}, cowboy: #{cowboy}, thousand_island: #{island}, ok")
    """
  end
end
