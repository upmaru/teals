defmodule Teals.ClientCertTest do
  # Client certificates in each verification mode, against OTP's :ssl client.
  # Self-signed certificates of each key type are the server identities in
  # test/fixtures/identity; other shapes are in test/fixtures/client.
  use ExUnit.Case, async: true

  # Clients log the alerts they receive.
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @ca [cacertfile: Path.join([@fixtures, "ca", "cert.pem"])]

  defp pair(dir, name) do
    [
      certfile: Path.join([@fixtures, dir, name, "cert.pem"]),
      keyfile: Path.join([@fixtures, dir, name, "key.pem"])
    ]
  end

  defp leaf(pair) do
    [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(pair[:certfile]))
    der
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    :ok
  end

  setup do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    on_exit(fn -> :gen_tcp.close(listen) end)
    %{listen: listen, port: port}
  end

  # The server's handshake result and the client's, with the client's socket
  # handed to the test process.
  defp handshake(ctx, server_opts, client_opts) do
    owner = self()

    client =
      Task.async(fn ->
        opts = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]

        with {:ok, tls} <- :ssl.connect(~c"localhost", ctx.port, opts ++ client_opts, 5000) do
          :ok = :ssl.controlling_process(tls, owner)
          {:ok, tls}
        end
      end)

    {:ok, config} = Teals.config(pair("identity", "ec-p256") ++ server_opts)
    {:ok, tcp} = :gen_tcp.accept(ctx.listen, 5000)
    {Teals.handshake(tcp, config, 5000), Task.await(client)}
  end

  # Accepted: returns what the server reports as the client's certificate,
  # after checking data still moves.
  defp accepted(ctx, server_opts, client_opts) do
    assert {{:ok, socket}, {:ok, tls}} = handshake(ctx, server_opts, client_opts)
    assert :ssl.send(tls, "ping") == :ok
    assert Teals.recv(socket, 4, 5000) == {:ok, "ping"}
    Teals.peercert(socket)
  end

  # Refused: returns the alert the client received. A TLS 1.3 client finishes
  # its side first and sees the alert on its next read.
  defp refused(ctx, server_opts, client_opts) do
    assert {{:error, {:tls, _}}, client} = handshake(ctx, server_opts, client_opts)

    case client do
      {:ok, tls} ->
        assert {:error, {:tls_alert, {alert, _}}} = :ssl.recv(tls, 0, 5000)
        alert

      {:error, {:tls_alert, {alert, _}}} ->
        alert
    end
  end

  describe "verify: :none" do
    test "asks for no certificate, so a client that has one sends none", ctx do
      assert accepted(ctx, [], pair("client", "issued")) == {:error, :no_peercert}
    end
  end

  describe "verify: :request" do
    test "accepts a client without a certificate", ctx do
      assert accepted(ctx, [verify: :request], []) == {:error, :no_peercert}
    end

    for name <- ["ec-p256", "ec-p384", "ed25519", "rsa2048", "rsa4096", "rsa8192"] do
      test "accepts a self-signed #{name} certificate", ctx do
        client = pair("identity", unquote(name))
        assert accepted(ctx, [verify: :request], client) == {:ok, leaf(client)}
      end
    end

    # OTP accepts these too; a full certificate parse refused the first two.
    for name <- [
          "x509-v1",
          "critical-ext",
          "expired",
          "not-yet-valid",
          "self-signed",
          "issued",
          "issued-expired"
        ] do
      test "accepts a #{name} certificate", ctx do
        client = pair("client", unquote(name))
        assert accepted(ctx, [verify: :request], client) == {:ok, leaf(client)}
      end
    end

    # The certificate request offers no signature scheme for these keys, so
    # OTP's client sends no certificate.
    for name <- ["ec-p521", "rsa-pss"] do
      test "takes a client with only a #{name} certificate as having none", ctx do
        client = pair("identity", unquote(name))
        assert accepted(ctx, [verify: :request], client) == {:error, :no_peercert}
      end
    end

    # For Ed448 OTP's client sends the certificate anyway, labelling its
    # signature Ed25519, which an Ed448 key cannot have made.
    test "refuses an Ed448 certificate the client sends without a scheme for it", ctx do
      assert refused(ctx, [verify: :request], pair("identity", "ed448")) == :decrypt_error
    end

    test "refuses a certificate the client signs for with another key", ctx do
      client = [
        certfile: pair("identity", "ec-p256")[:certfile],
        keyfile: pair("client", "issued")[:keyfile]
      ]

      assert refused(ctx, [verify: :request], client) == :decrypt_error
    end
  end

  describe "verify: :optional" do
    test "accepts a client without a certificate", ctx do
      assert accepted(ctx, [verify: :optional] ++ @ca, []) == {:error, :no_peercert}
    end

    test "accepts a certificate the CA issued", ctx do
      client = pair("client", "issued")
      assert accepted(ctx, [verify: :optional] ++ @ca, client) == {:ok, leaf(client)}
    end

    test "refuses a self-signed certificate", ctx do
      assert refused(ctx, [verify: :optional] ++ @ca, pair("client", "self-signed")) ==
               :unknown_ca
    end

    test "refuses a certificate the CA issued for servers only", ctx do
      assert refused(ctx, [verify: :optional] ++ @ca, pair("identity", "chain")) ==
               :unsupported_certificate
    end

    test "refuses an expired certificate the CA issued", ctx do
      assert refused(ctx, [verify: :optional] ++ @ca, pair("client", "issued-expired")) ==
               :certificate_expired
    end
  end

  describe "verify: :required" do
    test "refuses a client without a certificate", ctx do
      assert refused(ctx, [verify: :required] ++ @ca, []) == :certificate_required
    end

    test "accepts a certificate the CA issued", ctx do
      client = pair("client", "issued")
      assert accepted(ctx, [verify: :required] ++ @ca, client) == {:ok, leaf(client)}
    end

    test "refuses a self-signed certificate", ctx do
      assert refused(ctx, [verify: :required] ++ @ca, pair("client", "self-signed")) ==
               :unknown_ca
    end

    test "refuses a certificate the CA issued for servers only", ctx do
      assert refused(ctx, [verify: :required] ++ @ca, pair("identity", "chain")) ==
               :unsupported_certificate
    end

    test "refuses an expired certificate the CA issued", ctx do
      assert refused(ctx, [verify: :required] ++ @ca, pair("client", "issued-expired")) ==
               :certificate_expired
    end
  end
end
