defmodule Teals.CliTest do
  # The `incus` and Docker CLIs against a small HTTPS endpoint on this library
  # in each client verification mode. The endpoint answers the requests the
  # commands make (Incus's /1.0, Docker's /_ping and /version) and reports, for
  # each connection, the negotiated protocol, the client's certificate and the
  # requests served. Each CLI runs with scratch configuration in a temporary
  # directory; tests for a CLI that is not installed are excluded.
  use ExUnit.Case, async: true

  @moduletag :capture_log
  @moduletag :tmp_dir

  @fixtures Path.expand("../fixtures", __DIR__)
  @ca [cacertfile: Path.join([@fixtures, "ca", "cert.pem"])]
  # Like the gateway's default identity: self-signed ECDSA P-384, CA:FALSE,
  # naming localhost and 127.0.0.1.
  @identity Path.join([@fixtures, "identity", "ec-p384"])

  defp fixture(dir, name, file), do: Path.join([@fixtures, dir, name, file])

  defp der(certfile) do
    [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(certfile))
    der
  end

  # Starts the endpoint with these server options; returns its port.
  defp endpoint(server_opts) do
    {:ok, config} =
      Teals.config(
        [
          certfile: Path.join(@identity, "cert.pem"),
          keyfile: Path.join(@identity, "key.pem"),
          alpn: ["http/1.1"]
        ] ++ server_opts
      )

    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    test = self()
    acceptor = spawn_link(fn -> accept(listen, config, test) end)
    :ok = :gen_tcp.controlling_process(listen, acceptor)
    on_exit(fn -> Process.exit(acceptor, :kill) end)
    port
  end

  defp accept(listen, config, test) do
    {:ok, tcp} = :gen_tcp.accept(listen)

    pid =
      spawn(fn ->
        receive do
          :go -> send(test, {:connection, connection(tcp, config)})
        end
      end)

    :ok = :gen_tcp.controlling_process(tcp, pid)
    send(pid, :go)
    accept(listen, config, test)
  end

  defp connection(tcp, config) do
    case Teals.handshake(tcp, config, 10_000) do
      {:ok, socket} ->
        alpn = Teals.negotiated_protocol(socket)
        cert = Teals.peercert(socket)
        requests = serve(socket, "", [])
        Teals.close(socket)
        %{alpn: alpn, cert: cert, requests: requests}

      {:error, reason} ->
        {:refused, reason}
    end
  end

  # Serves requests until the client goes; returns them as "METHOD path".
  defp serve(socket, buffer, served) do
    case request(socket, buffer) do
      {method, path, rest} ->
        :ok = Teals.send(socket, reply(method, path))
        serve(socket, rest, ["#{method} #{path}" | served])

      :closed ->
        Enum.reverse(served)
    end
  end

  defp request(socket, buffer) do
    case :binary.split(buffer, "\r\n\r\n") do
      [head, rest] ->
        [line | headers] = String.split(head, "\r\n")
        [method, path | _] = String.split(line, " ")
        body(socket, method, path, rest, content_length(headers))

      [_] ->
        case Teals.recv(socket, 0, 15_000) do
          {:ok, data} -> request(socket, buffer <> data)
          {:error, _} -> :closed
        end
    end
  end

  defp content_length(headers) do
    Enum.find_value(headers, 0, fn header ->
      with [name, value] <- String.split(header, ":", parts: 2),
           "content-length" <- String.downcase(name) do
        String.to_integer(String.trim(value))
      else
        _ -> nil
      end
    end)
  end

  defp body(socket, method, path, rest, length) when byte_size(rest) < length do
    case Teals.recv(socket, 0, 15_000) do
      {:ok, data} -> body(socket, method, path, rest <> data, length)
      {:error, _} -> :closed
    end
  end

  defp body(_socket, method, path, rest, length) do
    <<_::binary-size(length), rest::binary>> = rest
    {method, path, rest}
  end

  defp reply(method, path) do
    {status, headers, body} = response(path)
    body = if method == "HEAD", do: "", else: body

    [
      "HTTP/1.1 #{status}\r\n",
      Enum.map(headers, fn {name, value} -> "#{name}: #{value}\r\n" end),
      "content-length: #{byte_size(body)}\r\n\r\n",
      body
    ]
  end

  defp response("/1.0" <> _) do
    metadata = %{
      "api_extensions" => [],
      "api_status" => "stable",
      "api_version" => "1.0",
      "auth" => "trusted",
      "auth_methods" => ["tls"],
      "public" => false,
      "environment" => %{
        "addresses" => ["127.0.0.1"],
        "architectures" => ["aarch64"],
        "certificate" => File.read!(Path.join(@identity, "cert.pem")),
        "server" => "incus",
        "server_name" => "teals",
        "server_version" => "7.5.1",
        "server_clustered" => false,
        "kernel" => "Linux",
        "os_name" => "teals"
      }
    }

    sync =
      %{"type" => "sync", "status" => "Success", "status_code" => 200, "metadata" => metadata}

    {"200 OK", [{"content-type", "application/json"}], json(sync)}
  end

  defp response("/_ping") do
    {"200 OK", [{"api-version", "1.51"}, {"ostype", "linux"}, {"content-type", "text/plain"}],
     "OK"}
  end

  defp response("/v" <> rest) do
    case String.split(rest, "/", parts: 2) do
      [_version, "version"] ->
        version = %{
          "Version" => "29.8.2",
          "ApiVersion" => "1.51",
          "MinAPIVersion" => "1.24",
          "Os" => "linux",
          "Arch" => "arm64"
        }

        {"200 OK", [{"content-type", "application/json"}], json(version)}

      _ ->
        not_found()
    end
  end

  defp response(_path), do: not_found()

  defp not_found,
    do: {"404 Not Found", [{"content-type", "application/json"}], json(%{"message" => "no"})}

  defp json(term), do: term |> :json.encode() |> IO.iodata_to_binary()

  # Runs a CLI; returns its exit status and output.
  defp run(cli, args, env) do
    task = Task.async(fn -> System.cmd(cli, args, env: env, stderr_to_stdout: true) end)
    {output, status} = Task.await(task, 30_000)
    {status, output}
  end

  # The connections the endpoint reported, once they stop arriving.
  defp connections(acc \\ []) do
    receive do
      {:connection, connection} -> connections([connection | acc])
    after
      500 -> Enum.reverse(acc)
    end
  end

  defp served(connections), do: Enum.filter(connections, &is_map/1)
  defp refusals(connections), do: Enum.reject(connections, &is_map/1)

  # Every served connection negotiated no protocol and had this certificate,
  # and between them they served these requests.
  defp assert_served(connections, cert, requests) do
    served = served(connections)
    assert served != [], inspect(connections)

    for connection <- served do
      assert connection.alpn == {:error, :protocol_not_negotiated}
      assert connection.cert == cert
    end

    all = Enum.flat_map(served, & &1.requests)

    for request <- requests do
      assert Enum.any?(all, &(&1 =~ request)), "#{inspect(request)} in #{inspect(all)}"
    end
  end

  # Every handshake was refused for this reason, so no request was served.
  defp assert_refused(connections, reason) do
    assert [_ | _] = refusals = refusals(connections)

    for refusal <- refusals do
      assert {:refused, {:tls, message}} = refusal
      assert message =~ reason
    end

    assert served(connections) == []
  end

  describe "incus" do
    @describetag :incus

    # A remote as `incus remote add` writes it, with this client certificate.
    defp incus_conf(dir, port, certfile, keyfile) do
      File.mkdir_p!(Path.join(dir, "servercerts"))
      File.cp!(Path.join(@identity, "cert.pem"), Path.join([dir, "servercerts", "t.crt"]))
      File.cp!(certfile, Path.join(dir, "client.crt"))
      File.cp!(keyfile, Path.join(dir, "client.key"))

      File.write!(Path.join(dir, "config.yml"), """
      default-remote: t
      remotes:
        t:
          addr: https://127.0.0.1:#{port}
          auth_type: tls
          protocol: incus
      """)

      [{"INCUS_CONF", dir}]
    end

    defp incus_query(env), do: run("incus", ["query", "t:/1.0"], env)

    test "verify: :request, the CLI's own certificate through remote add", %{tmp_dir: dir} do
      port = endpoint(verify: :request)
      env = [{"INCUS_CONF", dir}]

      add = ["remote", "add", "t", "https://127.0.0.1:#{port}", "--accept-certificate"]
      assert {0, _} = run("incus", add, env)
      assert {0, output} = incus_query(env)
      assert output =~ ~s("server_version": "7.5.1")

      # The CLI first checks the server's certificate normally and refuses it;
      # it then fetches it without a client certificate, and uses its own
      # certificate on every request.
      connections = connections()
      cert = {:ok, der(Path.join(dir, "client.crt"))}
      served = served(connections)
      assert Enum.any?(served, &(&1.cert == {:error, :no_peercert}))
      assert_served(Enum.reject(served, &(&1.cert == {:error, :no_peercert})), cert, ["GET /1.0"])
    end

    test "verify: :none, no certificate is asked for", %{tmp_dir: dir} do
      port = endpoint([])
      certfile = fixture("client", "self-signed", "cert.pem")
      env = incus_conf(dir, port, certfile, fixture("client", "self-signed", "key.pem"))
      assert {0, _} = incus_query(env)
      assert_served(connections(), {:error, :no_peercert}, ["GET /1.0"])
    end

    for mode <- [:optional, :required] do
      test "verify: #{inspect(mode)}, a certificate the CA issued", %{tmp_dir: dir} do
        port = endpoint([verify: unquote(mode)] ++ @ca)
        certfile = fixture("client", "issued", "cert.pem")
        env = incus_conf(dir, port, certfile, fixture("client", "issued", "key.pem"))
        assert {0, _} = incus_query(env)
        assert_served(connections(), {:ok, der(certfile)}, ["GET /1.0"])
      end
    end

    # Go's client sends its certificate only if one of the CAs the server
    # names issued it, so a self-signed one is not sent: :optional takes the
    # client as having none, and :required refuses it.
    test "verify: :optional, a self-signed certificate is not sent", %{tmp_dir: dir} do
      port = endpoint([verify: :optional] ++ @ca)
      certfile = fixture("client", "self-signed", "cert.pem")
      env = incus_conf(dir, port, certfile, fixture("client", "self-signed", "key.pem"))
      assert {0, _} = incus_query(env)
      assert_served(connections(), {:error, :no_peercert}, ["GET /1.0"])
    end

    test "verify: :required, a self-signed certificate is not sent and the client is refused",
         %{tmp_dir: dir} do
      port = endpoint([verify: :required] ++ @ca)
      certfile = fixture("client", "self-signed", "cert.pem")
      env = incus_conf(dir, port, certfile, fixture("client", "self-signed", "key.pem"))
      assert {status, _} = incus_query(env)
      assert status != 0
      assert_refused(connections(), "peer sent no certificates")
    end
  end

  describe "docker" do
    @describetag :docker

    # The CLI asks for the API version the server offers or its own, if older.
    @docker_requests ["HEAD /_ping", ~r"^GET /v1\.\d+/version$"]

    # The CLI's TLS settings: the server's own certificate as its CA, and
    # this client certificate.
    defp docker_env(dir, port, certfile, keyfile) do
      certs = Path.join(dir, "certs")
      File.mkdir_p!(certs)
      File.cp!(Path.join(@identity, "cert.pem"), Path.join(certs, "ca.pem"))
      File.cp!(certfile, Path.join(certs, "cert.pem"))
      File.cp!(keyfile, Path.join(certs, "key.pem"))

      [
        {"DOCKER_HOST", "tcp://127.0.0.1:#{port}"},
        {"DOCKER_TLS_VERIFY", "1"},
        {"DOCKER_CERT_PATH", certs},
        {"DOCKER_CONFIG", Path.join(dir, "config")},
        {"DOCKER_CONTEXT", nil}
      ]
    end

    defp docker_version(env) do
      run("docker", ["version", "--format", "{{.Server.Version}}"], env)
    end

    defp docker(dir, server_opts, client) do
      port = endpoint(server_opts)
      certfile = fixture("client", client, "cert.pem")
      env = docker_env(dir, port, certfile, fixture("client", client, "key.pem"))
      {docker_version(env), der(certfile)}
    end

    # Docker's documented procedure issues client certificates from a CA,
    # but in :request mode any certificate whose key the CLI proves will do.
    for client <- ["self-signed", "issued", "expired"] do
      test "verify: :request, a #{client} certificate", %{tmp_dir: dir} do
        {result, der} = docker(dir, [verify: :request], unquote(client))
        assert {0, "29.8.2\n"} = result
        assert_served(connections(), {:ok, der}, @docker_requests)
      end
    end

    test "verify: :none, no certificate is asked for", %{tmp_dir: dir} do
      {result, _der} = docker(dir, [], "self-signed")
      assert {0, "29.8.2\n"} = result
      assert_served(connections(), {:error, :no_peercert}, @docker_requests)
    end

    for mode <- [:optional, :required] do
      test "verify: #{inspect(mode)}, a certificate the CA issued", %{tmp_dir: dir} do
        {result, der} = docker(dir, [verify: unquote(mode)] ++ @ca, "issued")
        assert {0, "29.8.2\n"} = result
        assert_served(connections(), {:ok, der}, @docker_requests)
      end

      test "verify: #{inspect(mode)}, an expired certificate the CA issued is refused",
           %{tmp_dir: dir} do
        {{status, _output}, _der} = docker(dir, [verify: unquote(mode)] ++ @ca, "issued-expired")
        assert status != 0
        assert_refused(connections(), "certificate expired")
      end
    end

    # As with incus, Go's client does not send a certificate that none of the
    # CAs the server names issued.
    test "verify: :optional, a self-signed certificate is not sent", %{tmp_dir: dir} do
      {result, _der} = docker(dir, [verify: :optional] ++ @ca, "self-signed")
      assert {0, "29.8.2\n"} = result
      assert_served(connections(), {:error, :no_peercert}, @docker_requests)
    end

    test "verify: :required, a self-signed certificate is not sent and the client is refused",
         %{tmp_dir: dir} do
      {{status, _output}, _der} = docker(dir, [verify: :required] ++ @ca, "self-signed")
      assert status != 0
      assert_refused(connections(), "peer sent no certificates")
    end
  end
end
