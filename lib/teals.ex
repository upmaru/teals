defmodule Teals do
  @moduledoc """
  TLS 1.3 server sockets that keep the half-close TLS 1.3 allows, for Ranch
  and Cowboy, backed by rustls in a NIF.

  The library is being built from the OpenSpec change
  `add-half-close-tls-server`. So far it provides `config/1`; sockets, the
  Ranch transport and the Cowboy stream handler follow.
  """

  alias Teals.{Config, Native}

  @verify_modes [:none, :request, :optional, :required]
  @options [
    :certfile,
    :cert,
    :keyfile,
    :key,
    :verify,
    :cacertfile,
    :cacerts,
    :alpn,
    :close_timeout
  ]

  @typedoc """
  Options for `config/1`.

    * `:certfile` or `:cert` - the server certificate chain, leaf first, as a
      PEM file path or PEM binary. Required.
    * `:keyfile` or `:key` - the leaf's private key (PKCS#8, PKCS#1 or SEC1),
      as a PEM file path or PEM binary. Required.
    * `:verify` - client certificate verification, `:none` (default),
      `:request`, `:optional` or `:required`. See below.
    * `:cacertfile` or `:cacerts` - the CA certificates that issue client
      certificates, as a PEM file path or PEM binary. Required for `:optional`
      and `:required`, refused otherwise.
    * `:alpn` - ALPN protocols to offer, in preference order, for example
      `["http/1.1"]`. Default none.
    * `:close_timeout` - milliseconds that closing may take to flush data
      already accepted, including when the socket's owner exits. Default
      1,000.

  Client verification modes:

    * `:none` - no certificate is asked for.
    * `:request` - a certificate is asked for, naming no CA. Any certificate
      is accepted, and none; the client must prove it holds the certificate's
      key. Nothing else in the certificate is checked, so a host that uses
      it to authenticate must decide trust itself, for example by
      fingerprint.
    * `:optional` - no certificate, or one issued by a configured CA.
    * `:required` - only a certificate issued by a configured CA.

  Server keys may be ECDSA P-256 or P-384, Ed25519, or RSA of 2048 to 4096
  bits. Only TLS 1.3 is offered.
  """
  @type config_option ::
          {:certfile, Path.t()}
          | {:cert, binary()}
          | {:keyfile, Path.t()}
          | {:key, binary()}
          | {:verify, Config.verify()}
          | {:cacertfile, Path.t()}
          | {:cacerts, binary()}
          | {:alpn, [binary()]}
          | {:close_timeout, pos_integer()}

  @typedoc "Why `config/1` refused its options."
  @type config_error ::
          {:unknown_option, atom()}
          | {:missing_option, atom()}
          | {:conflicting_options, [atom()]}
          | {:invalid_option, atom()}
          | {:unexpected_option, atom()}
          | {:file, atom(), File.posix()}
          | :no_certificate
          | :invalid_certificate
          | :invalid_key
          | :key_mismatch
          | {:unsupported_key, String.t()}
          | :no_cacerts
          | :invalid_cacerts
          | {:tls, String.t()}

  @doc """
  Validates a server configuration and builds it once, for use by every
  connection.

  Returns `{:ok, config}`, or `{:error, reason}` without a configuration. An
  error never contains key material.

      {:ok, config} =
        Teals.config(
          certfile: "server.pem",
          keyfile: "server-key.pem",
          verify: :request,
          alpn: ["http/1.1"]
        )

  See `t:config_option/0` for the options.
  """
  @spec config([config_option()]) :: {:ok, Config.t()} | {:error, config_error()}
  def config(opts) when is_list(opts) do
    with :ok <- known(opts),
         {:ok, verify} <- verify(opts),
         {:ok, alpn} <- alpn(opts),
         {:ok, close_timeout} <- close_timeout(opts),
         {:ok, cert} <- pem(opts, :certfile, :cert, :required),
         {:ok, key} <- pem(opts, :keyfile, :key, :required),
         {:ok, cacerts} <- cacerts(opts, verify) do
      case Native.config_new(cert, key, verify, cacerts, alpn) do
        {:ok, handle} ->
          {:ok, %Config{handle: handle, verify: verify, alpn: alpn, close_timeout: close_timeout}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp known(opts) do
    case Enum.find(opts, &(not match?({key, _} when key in @options, &1))) do
      nil -> :ok
      {key, _} when is_atom(key) -> {:error, {:unknown_option, key}}
      _ -> {:error, {:invalid_option, :options}}
    end
  end

  defp verify(opts) do
    case Keyword.get(opts, :verify, :none) do
      mode when mode in @verify_modes -> {:ok, mode}
      _ -> {:error, {:invalid_option, :verify}}
    end
  end

  defp alpn(opts) do
    alpn = Keyword.get(opts, :alpn, [])

    if is_list(alpn) and Enum.all?(alpn, &(is_binary(&1) and byte_size(&1) in 1..255)) do
      {:ok, alpn}
    else
      {:error, {:invalid_option, :alpn}}
    end
  end

  defp close_timeout(opts) do
    case Keyword.get(opts, :close_timeout, 1_000) do
      timeout when is_integer(timeout) and timeout > 0 -> {:ok, timeout}
      _ -> {:error, {:invalid_option, :close_timeout}}
    end
  end

  defp cacerts(opts, verify) when verify in [:optional, :required],
    do: pem(opts, :cacertfile, :cacerts, :required)

  defp cacerts(opts, _verify) do
    case Enum.find([:cacertfile, :cacerts], &Keyword.has_key?(opts, &1)) do
      nil -> {:ok, nil}
      key -> {:error, {:unexpected_option, key}}
    end
  end

  # PEM from a file option or a binary option, exactly one of the two.
  defp pem(opts, file_key, pem_key, :required) do
    case {Keyword.fetch(opts, file_key), Keyword.fetch(opts, pem_key)} do
      {{:ok, _}, {:ok, _}} ->
        {:error, {:conflicting_options, [file_key, pem_key]}}

      {:error, :error} ->
        {:error, {:missing_option, file_key}}

      {{:ok, path}, :error} when is_binary(path) ->
        case File.read(path) do
          {:ok, pem} -> {:ok, pem}
          {:error, reason} -> {:error, {:file, file_key, reason}}
        end

      {:error, {:ok, pem}} when is_binary(pem) ->
        {:ok, pem}

      {{:ok, _}, :error} ->
        {:error, {:invalid_option, file_key}}

      {:error, {:ok, _}} ->
        {:error, {:invalid_option, pem_key}}
    end
  end
end
