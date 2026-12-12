defmodule Teals.Native do
  @moduledoc false
  # The rustls NIF. Releases load a precompiled library verified by checksum;
  # developing this library builds it from source (config/config.exs), as does
  # TEALS_BUILD=1 for a consumer. An explicit :force_build option takes the
  # place of rustler_precompiled's own config, so that config is read here: a
  # -dev version always builds, and this keeps a release version doing so too.

  version = Mix.Project.config()[:version]

  use RustlerPrecompiled,
    otp_app: :teals,
    crate: "teals_nif",
    base_url: "https://github.com/upmaru/teals/releases/download/v#{version}",
    version: version,
    force_build:
      System.get_env("TEALS_BUILD") in ["1", "true"] or
        Application.compile_env(:rustler_precompiled, [:force_build, :teals], false),
    # Passed to Cargo only for a source build; set by this repository's own
    # config, never by a consumer's.
    features: Application.compile_env(:teals, :native_features, []),
    nif_versions: ["2.17"],
    targets: ~w(aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu)

  # Older NIFs leave these stubs in place. Never substitute another algorithm.
  def mldsa65_generate_key, do: {:error, :unavailable}
  def mldsa65_load_key(_der), do: {:error, :unavailable}
  def mldsa65_public_key(_key), do: {:error, :unavailable}
  def mldsa65_sign(_key, _message), do: {:error, :unavailable}
  def mldsa65_verify(_public_key, _message, _signature), do: {:error, :unavailable}

  # Runs on a dirty CPU scheduler.
  def config_new(_cert_pem, _key_pem, _verify, _cacerts_pem, _alpn), do: err()

  # One connection. Only its connection process calls these, which fixes the
  # order of the ciphertext. Inputs over 64 KiB raise `badarg`.
  #
  # feed/2 and feed_handshake/2 return {:ok, plaintext, ciphertext, state} or
  # {:error, reason, plaintext, ciphertext}, with state :handshaking, :open or
  # :read_closed; on error the plaintext is that of the records before the one
  # that failed. feed_handshake/2 runs on a dirty CPU scheduler; feed/2
  # raises `badarg` while the handshake is in progress.
  def connection_new(_config), do: err()
  def feed_handshake(_conn, _ciphertext), do: err()
  def feed(_conn, _ciphertext), do: err()
  # {:ok, ciphertext} | {:error, :handshaking | :write_closed | :closed}
  def encrypt(_conn, _plaintext), do: err()
  # The ciphertext carrying close_notify; empty after the first call.
  def close_write(_conn), do: err()
  # DER binary or nil.
  def peer_certificate(_conn), do: err()
  # Binary or nil.
  def alpn_protocol(_conn), do: err()
  # Panics while holding the connection's lock. Only builds with the
  # test-panic feature have it; otherwise this stub remains.
  def connection_panic(_conn), do: err()

  defp err, do: :erlang.nif_error(:nif_not_loaded)
end
