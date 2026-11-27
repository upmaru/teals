defmodule Teals.Native do
  @moduledoc false
  # The rustls NIF. Releases load a precompiled library verified by checksum;
  # developing this library builds it from source (config/config.exs), as does
  # TEALS_BUILD=1 for a consumer.

  version = Mix.Project.config()[:version]

  use RustlerPrecompiled,
    otp_app: :teals,
    crate: "teals_nif",
    base_url: "https://github.com/upmaru/teals/releases/download/v#{version}",
    version: version,
    force_build: System.get_env("TEALS_BUILD") in ["1", "true"],
    nif_versions: ["2.17"],
    targets: ~w(aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu)

  # Runs on a dirty CPU scheduler.
  def config_new(_cert_pem, _key_pem, _verify, _cacerts_pem, _alpn), do: err()

  defp err, do: :erlang.nif_error(:nif_not_loaded)
end
