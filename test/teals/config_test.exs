defmodule Teals.ConfigTest do
  use ExUnit.Case, async: true

  @fixtures Path.expand("../fixtures", __DIR__)

  defp identity(name), do: Path.join([@fixtures, "identity", name])
  defp certfile(name), do: Path.join(identity(name), "cert.pem")
  defp keyfile(name), do: Path.join(identity(name), "key.pem")
  defp cacertfile, do: Path.join([@fixtures, "ca", "cert.pem"])

  defp opts(name, extra \\ []), do: [certfile: certfile(name), keyfile: keyfile(name)] ++ extra

  describe "identities" do
    test "supported server keys build a configuration" do
      for name <- ~w(ec-p256 ec-p384 rsa2048 rsa4096 ed25519 chain) do
        assert {:ok, %Teals.Config{}} = Teals.config(opts(name)), name
      end
    end

    test "PEM binaries work like files" do
      assert {:ok, _} =
               Teals.config(
                 cert: File.read!(certfile("ec-p384")),
                 key: File.read!(keyfile("ec-p384"))
               )
    end

    test "unsupported server keys are named" do
      for {name, key} <- [
            {"ec-p521", "ECDSA P-521"},
            {"rsa1024", "RSA 1024-bit"},
            {"rsa8192", "RSA 8192-bit"},
            {"ed448", "Ed448"},
            {"rsa-pss", "RSA-PSS"}
          ] do
        assert Teals.config(opts(name)) == {:error, {:unsupported_key, key}}, name
      end
    end

    test "a key that does not match the certificate is refused" do
      assert Teals.config(certfile: certfile("ec-p384"), keyfile: keyfile("chain")) ==
               {:error, :key_mismatch}
    end

    test "malformed material is refused" do
      key = File.read!(keyfile("ec-p384"))
      assert Teals.config(cert: "", key: key) == {:error, :no_certificate}
      assert Teals.config(cert: key, key: key) == {:error, :no_certificate}

      assert Teals.config(cert: File.read!(certfile("ec-p384")), key: "") ==
               {:error, :invalid_key}

      assert Teals.config(certfile: certfile("ec-p384"), keyfile: "/nonexistent/key.pem") ==
               {:error, {:file, :keyfile, :enoent}}
    end
  end

  describe "client verification" do
    test "defaults to :none" do
      assert {:ok, config} = Teals.config(opts("ec-p384"))
      assert Teals.Config.verify(config) == :none
    end

    test ":request needs no CA and refuses one" do
      assert {:ok, config} = Teals.config(opts("ec-p384", verify: :request))
      assert Teals.Config.verify(config) == :request

      assert Teals.config(opts("ec-p384", verify: :request, cacertfile: cacertfile())) ==
               {:error, {:unexpected_option, :cacertfile}}

      assert Teals.config(opts("ec-p384", cacerts: File.read!(cacertfile()))) ==
               {:error, {:unexpected_option, :cacerts}}
    end

    test ":optional and :required need CA certificates" do
      for mode <- [:optional, :required] do
        assert {:ok, config} =
                 Teals.config(opts("ec-p384", verify: mode, cacertfile: cacertfile()))

        assert Teals.Config.verify(config) == mode

        assert Teals.config(opts("ec-p384", verify: mode)) ==
                 {:error, {:missing_option, :cacertfile}}

        assert Teals.config(opts("ec-p384", verify: mode, cacerts: "")) == {:error, :no_cacerts}
      end
    end

    test "unknown modes are refused" do
      assert Teals.config(opts("ec-p384", verify: :verify_peer)) ==
               {:error, {:invalid_option, :verify}}
    end
  end

  describe "options" do
    test "key exchange groups are fixed" do
      for option <- [:key_exchange, :groups] do
        assert Teals.config(opts("ec-p256", [{option, [:x25519]}])) ==
                 {:error, {:unknown_option, option}}
      end
    end

    test "ALPN protocols are kept in order" do
      assert {:ok, config} = Teals.config(opts("ec-p384", alpn: ["h2", "http/1.1"]))
      assert Teals.Config.alpn(config) == ["h2", "http/1.1"]
      assert {:ok, config} = Teals.config(opts("ec-p384"))
      assert Teals.Config.alpn(config) == []
    end

    test "invalid ALPN protocols are refused" do
      for alpn <- ["http/1.1", [""], [:http], [String.duplicate("a", 256)]] do
        assert Teals.config(opts("ec-p384", alpn: alpn)) == {:error, {:invalid_option, :alpn}}
      end
    end

    test "close_timeout defaults to 1,000 ms" do
      assert {:ok, config} = Teals.config(opts("ec-p384"))
      assert Teals.Config.close_timeout(config) == 1_000
      assert {:ok, config} = Teals.config(opts("ec-p384", close_timeout: 250))
      assert Teals.Config.close_timeout(config) == 250

      for timeout <- [0, -1, 1.5, :infinity] do
        assert Teals.config(opts("ec-p384", close_timeout: timeout)) ==
                 {:error, {:invalid_option, :close_timeout}}
      end
    end

    test "unknown, missing and conflicting options are refused" do
      assert Teals.config(opts("ec-p384", versions: [:"tlsv1.3"])) ==
               {:error, {:unknown_option, :versions}}

      assert Teals.config(keyfile: keyfile("ec-p384")) == {:error, {:missing_option, :certfile}}
      assert Teals.config(certfile: certfile("ec-p384")) == {:error, {:missing_option, :keyfile}}

      assert Teals.config(opts("ec-p384", cert: File.read!(certfile("ec-p384")))) ==
               {:error, {:conflicting_options, [:certfile, :cert]}}

      assert Teals.config(certfile: ~c"charlist", keyfile: keyfile("ec-p384")) ==
               {:error, {:invalid_option, :certfile}}
    end
  end

  describe "key material" do
    test "never appears when a configuration is inspected" do
      key = File.read!(keyfile("ec-p384"))
      assert {:ok, config} = Teals.config(cert: File.read!(certfile("ec-p384")), key: key)

      inspected = inspect(config)
      assert inspected == ~s(#Teals.Config<[verify: :none, alpn: [], close_timeout: 1000]>)

      structural = inspect(config, structs: false, limit: :infinity, printable_limit: :infinity)
      refute structural =~ "PRIVATE KEY"

      [base64 | _] =
        key |> String.split("\n") |> Enum.reject(&(&1 == "" or &1 =~ "-----"))

      refute structural =~ base64
    end

    test "is not in errors" do
      key = File.read!(keyfile("ec-p384"))
      assert {:error, reason} = Teals.config(cert: File.read!(certfile("chain")), key: key)
      refute inspect(reason, limit: :infinity, printable_limit: :infinity) =~ "PRIVATE"
    end
  end
end
