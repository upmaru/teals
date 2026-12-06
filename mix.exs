defmodule Teals.MixProject do
  use Mix.Project

  @version "0.2.0-dev"
  @source_url "https://github.com/upmaru/teals"

  def project do
    [
      app: :teals,
      version: @version,
      elixir: "~> 1.19",
      start_permanent: false,
      elixirc_paths: elixirc_paths(Mix.env()),
      deps: deps(),
      description:
        "TLS 1.3 server sockets with half-close, for Ranch, Cowboy and Bandit, backed by rustls",
      source_url: @source_url,
      homepage_url: @source_url,
      package: package(),
      docs: docs()
    ]
  end

  # A pure library: no application callback, so loading or starting it never
  # creates processes, listeners or state.
  def application do
    [extra_applications: [:logger]]
  end

  defp package do
    [
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url, "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md"},
      files: ~w(lib native/teals_nif/src native/teals_nif/Cargo.toml native/teals_nif/Cargo.lock
                native/teals_nif/core/src native/teals_nif/core/Cargo.toml
                checksum-Elixir.Teals.Native.exs mix.exs README.md CHANGELOG.md LICENSE NOTICE)
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      extras: ["README.md", "CHANGELOG.md"]
    ]
  end

  # Test helpers shared between test modules.
  defp elixirc_paths(env) when env in [:test, :asan, :artifact], do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  # Ranges, not exact pins: consumers resolve exact versions in their own
  # lockfiles.
  defp deps do
    [
      {:rustler_precompiled, "~> 0.10"},
      # Only for building the NIF from source; precompiled users do not need it.
      {:rustler, "~> 0.38", optional: true},
      # The Ranch transport and Cowboy stream handler are optional.
      {:ranch, "~> 2.2", optional: true},
      {:cowboy, "~> 2.12", optional: true},
      # An opt-in transport for Bandit HTTPS.
      {:thousand_island, "~> 1.6.0", optional: true},
      {:bandit, "~> 1.15.0", only: [:test, :asan, :artifact]},
      # Tests read the client certificate through Plug as well as Cowboy.
      {:plug_cowboy, "~> 2.7", only: [:test, :asan, :artifact]},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false}
    ]
  end
end
