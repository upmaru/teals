defmodule Teals.RanchTest do
  # Teals.Ranch under real Ranch listeners, TCP and Unix domain, against an
  # OTP :ssl client; and the library without Ranch or Cowboy, in VMs of their
  # own.
  use ExUnit.Case, async: true

  # Clients and Ranch log failed handshakes.
  @moduletag :capture_log

  alias Teals.Socket

  @fixtures Path.expand("../fixtures", __DIR__)

  defp identity(name, file), do: Path.join([@fixtures, "identity", name, file])

  defp config(name \\ "ec-p256") do
    {:ok, config} =
      Teals.config(certfile: identity(name, "cert.pem"), keyfile: identity(name, "key.pem"))

    config
  end

  defmodule Protocol do
    # Hands each handshaken socket to the test, then runs the test's function
    # on it in the connection's own process.
    @behaviour :ranch_protocol

    @impl true
    def start_link(ref, transport, opts),
      do: {:ok, :proc_lib.spawn_link(fn -> init(ref, transport, opts) end)}

    defp init(ref, transport, opts) do
      if opts[:proxy], do: send(opts.test, {:proxy, :ranch.recv_proxy_header(ref, 5000)})

      try do
        :ranch.handshake(ref)
      catch
        :exit, reason ->
          send(opts.test, {:handshake_failed, reason})
          exit(reason)
      else
        {:ok, socket} ->
          send(opts.test, {:accepted, self(), socket})
          opts.run.(socket, transport)
      end
    end
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:ranch)
    :ok
  end

  # Starts a listener whose connections run `run`; returns its ref.
  defp listen(run, opts \\ []) do
    ref = make_ref()
    socket_opts = Keyword.get(opts, :socket_opts, ip: {127, 0, 0, 1}, port: 0)
    config = Keyword.get(opts, :config, config())
    proto = %{test: self(), run: run, proxy: opts[:proxy]}

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: socket_opts ++ [config: config]},
        Protocol,
        proto
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    ref
  end

  @client_opts [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]

  defp connect(ref, opts \\ []),
    do: :ssl.connect(~c"localhost", :ranch.get_port(ref), @client_opts ++ opts, 5000)

  defp accepted do
    assert_receive {:accepted, pid, %Socket{} = socket}, 5000
    {pid, socket}
  end

  # Sends back what it reads until reading ends, then closes.
  defp echo(socket, transport) do
    case transport.recv(socket, 0, 5000) do
      {:ok, data} ->
        :ok = transport.send(socket, data)
        echo(socket, transport)

      {:error, _} ->
        transport.close(socket)
    end
  end

  # Forwards every message the connection's process gets to the test.
  defp forward(test) do
    receive do
      message ->
        send(test, {:got, message})
        forward(test)
    end
  end

  # nil while sending succeeds, so Enum.find_value/2 goes on.
  defp sent(transport, socket, data) do
    case transport.send(socket, data) do
      :ok -> nil
      error -> error
    end
  end

  defp recv_to_close(tls, acc \\ []) do
    case :ssl.recv(tls, 0, 5000) do
      {:ok, data} -> recv_to_close(tls, [acc | data])
      {:error, :closed} -> IO.iodata_to_binary(acc)
    end
  end

  defp der(name) do
    [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(identity(name, "cert.pem")))
    der
  end

  describe "the transport" do
    test "names itself and its messages, and refuses client calls" do
      assert Teals.Ranch.name() == :teals
      assert Teals.Ranch.secure()
      assert Teals.Ranch.messages() == {:teals, :teals_closed, :teals_error, :teals_passive}
      assert Teals.Ranch.connect(~c"localhost", 443, []) == {:error, :not_supported}
      assert Teals.Ranch.connect(~c"localhost", 443, [], 1000) == {:error, :not_supported}
    end

    test "refuses to listen without a configuration" do
      assert Teals.Ranch.listen(%{socket_opts: [port: 0]}) == {:error, :no_config}
      assert Teals.Ranch.listen(%{socket_opts: [port: 0, config: :none]}) == {:error, :no_config}
      assert Teals.Ranch.listen(%{}) == {:error, :no_config}
      assert to_string(Teals.Ranch.format_error(:no_config)) =~ "config"
      assert Teals.Ranch.format_error(:eaddrinuse) == :inet.format_error(:eaddrinuse)
    end
  end

  describe "a TCP listener" do
    test "hands the protocol a socket after the handshake" do
      test = self()

      ref =
        listen(fn socket, transport ->
          send(test, {:info, transport.peername(socket), transport.sockname(socket)})
          send(test, {:stat, transport.getstat(socket, [:recv_oct])})
          # :ranch_tcp's defaults, on the TCP socket beneath.
          send(test, {:tcp, :inet.getopts(socket.tcp, [:send_timeout, :send_timeout_close])})
          echo(socket, transport)
        end)

      {:ok, tls} = connect(ref)
      {_pid, _socket} = accepted()
      {:ok, client_addr} = :ssl.sockname(tls)
      assert_receive {:info, {:ok, ^client_addr}, {:ok, {{127, 0, 0, 1}, port}}}
      assert port == :ranch.get_port(ref)
      assert_receive {:stat, {:ok, [recv_oct: n]}} when n > 0
      assert_receive {:tcp, {:ok, [send_timeout: 30_000, send_timeout_close: true]}}

      :ok = :ssl.send(tls, "hello")
      assert {:ok, "hello"} = :ssl.recv(tls, 5, 5000)
      :ssl.close(tls)
    end

    test "closes a failed handshake and keeps accepting" do
      ref = listen(&echo/2)

      assert {:error, _} = connect(ref, versions: [:"tlsv1.2"])
      assert_receive {:handshake_failed, {:shutdown, {{:tls, _}, {{127, 0, 0, 1}, _}}}}, 5000

      {:ok, tls} = connect(ref)
      accepted()
      :ok = :ssl.send(tls, "after")
      assert {:ok, "after"} = :ssl.recv(tls, 5, 5000)
    end

    test "active: :once delivers exactly one message, with the owner's socket" do
      test = self()

      ref =
        listen(fn socket, transport ->
          :ok = transport.setopts(socket, active: :once)
          send(test, :armed)
          forward(test)
        end)

      {:ok, tls} = connect(ref)
      {_pid, socket} = accepted()
      assert_receive :armed

      :ok = :ssl.send(tls, "one")
      assert_receive {:got, {:teals, ^socket, "one"}}, 5000
      :ok = :ssl.send(tls, "two")
      refute_receive {:got, _}, 300
    end

    # A TLS record carries at most 16,384 bytes, so only a smaller buffer
    # shows the cap at work.
    for size <- [16_384, 1000] do
      test "a raw relay's options apply, and buffer: #{size} caps each message" do
        size = unquote(size)
        test = self()

        ref =
          listen(fn socket, transport ->
            send(test, {:set, transport.setopts(socket, active: false)})
            send(test, {:set, transport.setopts(socket, exit_on_close: false)})
            send(test, {:set, transport.setopts(socket, buffer: size)})
            send(test, {:set, transport.setopts(socket, active: true)})
            forward(test)
          end)

        {:ok, tls} = connect(ref)
        {_pid, socket} = accepted()
        for _ <- 1..4, do: assert_receive({:set, :ok})

        data = :crypto.strong_rand_bytes(200_000)
        :ok = :ssl.send(tls, data)
        chunks = receive_data(socket, byte_size(data))

        assert IO.iodata_to_binary(chunks) == data
        assert Enum.all?(chunks, &(byte_size(&1) <= size))
        assert Enum.any?(chunks, &(byte_size(&1) == size))
      end
    end

    test "linger and exit_on_close are ignored, other options refused" do
      test = self()

      ref =
        listen(fn socket, transport ->
          results =
            for opts <- [
                  [linger: {true, 0}],
                  [linger: {false, 10}],
                  [exit_on_close: true],
                  [buffer: 1_000_000],
                  [linger: :yes],
                  [exit_on_close: 1],
                  [buffer: 0],
                  [nodelay: true],
                  [packet: :line],
                  [:binary],
                  [active: :once, linger: :bad],
                  [active: :once, nodelay: true]
                ],
                do: {opts, transport.setopts(socket, opts)}

          send(test, {:results, results, transport.getopts(socket, [:active])})
          # Still passive after the refused lists.
          send(test, {:recv, transport.recv(socket, 0, 5000)})
        end)

      {:ok, tls} = connect(ref)
      accepted()
      assert_receive {:results, results, getopts}

      assert results == [
               {[linger: {true, 0}], :ok},
               {[linger: {false, 10}], :ok},
               {[exit_on_close: true], :ok},
               {[buffer: 1_000_000], :ok},
               {[linger: :yes], {:error, :einval}},
               {[exit_on_close: 1], {:error, :einval}},
               {[buffer: 0], {:error, :einval}},
               {[nodelay: true], {:error, :einval}},
               {[packet: :line], {:error, :einval}},
               {[:binary], {:error, :einval}},
               {[active: :once, linger: :bad], {:error, :einval}},
               {[active: :once, nodelay: true], {:error, :einval}}
             ]

      assert getopts == {:error, :einval}
      :ok = :ssl.send(tls, "passive")
      assert_receive {:recv, {:ok, "passive"}}, 5000
    end

    test "zero linger set while closing keeps the full response" do
      # A send returns once its data is queued, up to 512 KiB, so this one
      # returns while the client reads nothing.
      data = :crypto.strong_rand_bytes(512 * 1024)
      test = self()

      ref =
        listen(fn socket, transport ->
          # Not before the test monitors this process.
          receive do: (:go -> :ok)
          :ok = transport.send(socket, data)
          :ok = transport.shutdown(socket, :write)
          :ok = transport.setopts(socket, linger: {true, 0})
          send(test, :exiting)
        end)

      {:ok, tls} = connect(ref)
      {pid, _socket} = accepted()
      monitor = Process.monitor(pid)
      send(pid, :go)
      # The client reads only after the protocol has gone, so the response
      # is still queued when zero linger is set.
      assert_receive :exiting, 5000
      assert_receive {:DOWN, ^monitor, :process, ^pid, :normal}, 5000
      assert recv_to_close(tls) == data
    end

    test "the listener's TCP send_timeout fails writing to a peer that reads nothing" do
      test = self()

      ref =
        listen(
          fn socket, transport ->
            data = :crypto.strong_rand_bytes(1024 * 1024)
            send(test, {:sent, Enum.find_value(1..64, fn _ -> sent(transport, socket, data) end)})
          end,
          socket_opts: [ip: {127, 0, 0, 1}, port: 0, send_timeout: 200]
        )

      {:ok, _tls} = connect(ref)
      accepted()
      assert_receive {:sent, {:error, reason}}, 10_000
      assert reason in [:timeout, :closed]
    end

    test "sendfile sends a file through TLS" do
      path = Path.join(System.tmp_dir!(), "teals-sendfile-#{System.unique_integer([:positive])}")
      data = :crypto.strong_rand_bytes(300_000)
      File.write!(path, data)
      on_exit(fn -> File.rm(path) end)
      test = self()

      ref =
        listen(fn socket, transport ->
          send(test, {:sent, transport.sendfile(socket, path)})
          send(test, {:sent, transport.sendfile(socket, path, 1000, 100)})
          :ok = transport.shutdown(socket, :write)
          forward(test)
        end)

      {:ok, tls} = connect(ref)
      accepted()
      assert_receive {:sent, {:ok, 300_000}}, 5000
      assert_receive {:sent, {:ok, 100}}, 5000
      assert recv_to_close(tls) == data <> binary_part(data, 1000, 100)
    end

    test "reads a PROXY protocol header before the handshake" do
      ref = listen(&echo/2, proxy: true)

      {:ok, tcp} =
        :gen_tcp.connect({127, 0, 0, 1}, :ranch.get_port(ref), [:binary, active: false])

      :ok = :gen_tcp.send(tcp, "PROXY TCP4 192.0.2.1 198.51.100.2 40000 443\r\n")
      {:ok, tls} = :ssl.connect(tcp, @client_opts, 5000)

      assert_receive {:proxy, {:ok, header}}, 5000
      assert %{src_address: {192, 0, 2, 1}, src_port: 40_000, dest_port: 443} = header
      accepted()
      :ok = :ssl.send(tls, "proxied")
      assert {:ok, "proxied"} = :ssl.recv(tls, 7, 5000)
    end

    test "a new configuration applies to later connections only" do
      ref = listen(&echo/2)
      {:ok, before} = connect(ref)
      accepted()
      assert :ssl.peercert(before) == {:ok, der("ec-p256")}

      :ok = :ranch.suspend_listener(ref)

      :ok =
        :ranch.set_transport_options(ref, %{
          socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config("rsa2048")]
        })

      :ok = :ranch.resume_listener(ref)
      {:ok, later} = connect(ref)
      accepted()
      assert :ssl.peercert(later) == {:ok, der("rsa2048")}

      for tls <- [before, later] do
        :ok = :ssl.send(tls, "still")
        assert {:ok, "still"} = :ssl.recv(tls, 5, 5000)
      end
    end
  end

  test "a Unix domain listener" do
    # Short, for the 104-byte limit on socket paths.
    path = Path.join(System.tmp_dir!(), "teals-#{System.unique_integer([:positive])}.sock")
    test = self()

    ref =
      listen(
        fn socket, transport ->
          send(test, {:peer, transport.peername(socket), transport.sockname(socket)})
          echo(socket, transport)
        end,
        socket_opts: [ip: {:local, path}, port: 0]
      )

    {:ok, tcp} = :gen_tcp.connect({:local, path}, 0, [:binary, active: false])
    {:ok, tls} = :ssl.connect(tcp, @client_opts, 5000)
    accepted()
    assert_receive {:peer, {:ok, {:local, _}}, {:ok, {:local, _}}}

    :ok = :ssl.send(tls, "unix")
    assert {:ok, "unix"} = :ssl.recv(tls, 4, 5000)
    :ssl.close(tls)

    assert File.exists?(path)
    :ok = :ranch.stop_listener(ref)
    refute File.exists?(path)
  end

  # The library built and used in a VM without its optional dependencies:
  # the modules that need them compile to nothing, without diagnostics, and a
  # handshake still works.
  describe "optional dependencies" do
    @cowboy_apps ~w(cowboy cowlib cowboy_telemetry plug_cowboy)

    test "without Ranch, the transport and the stream handler are left out" do
      assert without(~w(ranch) ++ @cowboy_apps, ["Elixir.Teals.Ranch", "Elixir.Teals.Cowboy"]) =~
               "ranch: false, cowboy: false, ok"
    end

    test "with Ranch but without Cowboy, only the stream handler is left out" do
      assert without(@cowboy_apps, ["Elixir.Teals.Cowboy"]) =~ "ranch: true, cowboy: false, ok"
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
    ^ranch = Code.ensure_loaded?(Teals.Ranch)
    ^cowboy = Code.ensure_loaded?(Teals.Cowboy.StreamHandler)

    # Each module whose dependency is missing compiles to nothing.
    sources =
      [{ranch, "ranch.ex"}, {cowboy, "cowboy/stream_handler.ex"}]
      |> Enum.reject(&elem(&1, 0))
      |> Enum.map(&Path.join(lib, elem(&1, 1)))

    for source <- sources do
      {[], []} = Code.with_diagnostics(fn -> Code.compile_file(source) end)
    end

    ^ranch = Code.ensure_loaded?(Teals.Ranch)
    ^cowboy = Code.ensure_loaded?(Teals.Cowboy.StreamHandler)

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
    IO.puts("ranch: #{ranch}, cowboy: #{cowboy}, ok")
    """
  end

  defp receive_data(socket, size, acc \\ [])
  defp receive_data(_socket, size, acc) when size <= 0, do: Enum.reverse(acc)

  defp receive_data(socket, size, acc) do
    assert_receive {:got, {:teals, ^socket, data}}, 5000
    receive_data(socket, size - byte_size(data), [data | acc])
  end
end
