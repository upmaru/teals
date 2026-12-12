defmodule Teals.MLDSA65 do
  @moduledoc """
  Standalone, detached ML-DSA-65 signatures using the Teals NIF.

  Uses pure [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) with an empty
  context. Messages are binaries, including empty binaries and embedded zeros.
  The caller supplies the exact bytes, including any domain separator, and
  handles serialization and transport encoding. No TLS configuration, socket
  or listener is needed.

  Signing and verification process the whole message on a dirty CPU
  scheduler. Large messages can delay other work, including TLS handshakes.
  Bound message sizes and concurrency when handling untrusted input.

  Operations return `{:error, :unavailable}` if native support is missing.
  If the native module's load callback fails, calls return this error
  immediately for five seconds unless the module loads in the meantime.
  Generation and signing also return this error if the provider fails.
  There is no fallback to another algorithm.
  """

  alias Teals.Native

  @retry_at {__MODULE__, :retry_at}
  @retry_ms 5_000

  @opaque signing_key :: reference()

  @doc """
  Generates a key pair and returns `{:ok, signing_key, private_der}`.

  The handle can be shared between processes on this node. The third value
  is the **unencrypted private key**, a 54-byte PKCS#8 v1 DER document with
  the 32-byte seed ([RFC 9881 §6](https://www.rfc-editor.org/rfc/rfc9881#section-6)).
  Protect it as a secret. Store it securely if needed, never log it and drop
  references promptly. The BEAM cannot guarantee erasure of binary copies.
  The handle has no private key export operation.
  """
  @spec generate_key() :: {:ok, signing_key(), binary()} | {:error, :unavailable}
  def generate_key, do: native(&Native.mldsa65_generate_key/0)

  @doc """
  Loads the seed-form DER returned by `generate_key/0`.

  Returns `{:error, :invalid_private_key}` for other encodings or algorithms.
  The DER has no integrity protection. Authenticate stored keys separately.
  """
  @spec load_key(binary()) :: {:ok, signing_key()} | {:error, :invalid_private_key | :unavailable}
  def load_key(der) when is_binary(der), do: native(fn -> Native.mldsa65_load_key(der) end)
  def load_key(_), do: {:error, :invalid_private_key}

  @doc """
  Returns the raw 1,952-byte public key or `{:error, :invalid_signing_key}`
  for an invalid handle.
  """
  @spec public_key(signing_key()) ::
          {:ok, binary()} | {:error, :invalid_signing_key | :unavailable}
  def public_key(key), do: native(fn -> Native.mldsa65_public_key(key) end)

  @doc """
  Signs the message and returns a raw 3,309-byte signature. Repeated calls
  may produce different signatures. An invalid handle returns
  `{:error, :invalid_signing_key}` and a non-binary message returns
  `{:error, :invalid_message}`.
  """
  @spec sign(signing_key(), binary()) ::
          {:ok, binary()} | {:error, :invalid_signing_key | :invalid_message | :unavailable}
  def sign(key, message) when is_binary(message),
    do: native(fn -> Native.mldsa65_sign(key, message) end)

  def sign(_, _), do: {:error, :invalid_message}

  @doc """
  Returns `:ok` only if the detached signature verifies for these exact bytes.

  Returns `{:error, :invalid_public_key}` for a public key of the wrong type
  or size, `{:error, :invalid_message}` for a non-binary message and
  `{:error, :invalid_signature}` for malformed signatures or failed verification,
  including verification with the wrong key.
  """
  @spec verify(binary(), binary(), binary()) ::
          :ok
          | {:error, :invalid_public_key | :invalid_message | :invalid_signature | :unavailable}
  def verify(public_key, _, _) when not is_binary(public_key), do: {:error, :invalid_public_key}
  def verify(_, message, _) when not is_binary(message), do: {:error, :invalid_message}
  def verify(_, _, signature) when not is_binary(signature), do: {:error, :invalid_signature}

  def verify(public_key, message, signature) do
    native(fn -> Native.mldsa65_verify(public_key, message, signature) end)
  end

  defp native(call) do
    if :erlang.module_loaded(Native) or load_native?(), do: call.(), else: {:error, :unavailable}
  end

  # In interactive mode each failed on_load logs a warning. Share only a
  # retry deadline across callers, and bypass it as soon as the NIF loads.
  defp load_native? do
    now = System.monotonic_time(:millisecond)

    with true <- now >= :persistent_term.get(@retry_at, now),
         {:module, Native} <- Code.ensure_loaded(Native) do
      true
    else
      {:error, :on_load_failure} ->
        :persistent_term.put(@retry_at, System.monotonic_time(:millisecond) + @retry_ms)
        false

      _ ->
        false
    end
  end
end
