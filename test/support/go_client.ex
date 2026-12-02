defmodule Teals.Test.GoClient do
  @moduledoc false
  # The Go client of the interoperability, gateway and load tests
  # (test/go_client), built once, by test_helper.exs, before any test runs.
  # A cold build keeps every core busy for seconds, and CI's ASan jobs start
  # with no Go build cache. Built in each module's setup_all, three builds
  # ran beside the async tests and competed for the CPU with their timers,
  # on runners of three or four cores.

  @source Path.expand("../go_client", __DIR__)

  @doc "Builds the client; returns the path of its binary."
  def build! do
    go = System.find_executable("go") || raise "go not found: run the tests through mise"
    binary = Path.join([Mix.Project.build_path(), "go_client", "teals-go-client"])

    # GOTOOLCHAIN=local: never download a toolchain; the client uses only the
    # standard library.
    {output, status} =
      System.cmd(go, ["build", "-o", binary, "."],
        cd: @source,
        env: [{"GOTOOLCHAIN", "local"}, {"CGO_ENABLED", "0"}],
        stderr_to_stdout: true
      )

    if status != 0, do: raise("go build failed:\n" <> output)
    :persistent_term.put(__MODULE__, binary)
    binary
  end

  @doc "The binary built by build!/0."
  def binary, do: :persistent_term.get(__MODULE__)
end
