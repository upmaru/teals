defmodule Teals.Test.GoClient do
  @moduledoc false
  # The Go client of the interoperability, gateway and load tests
  # (test/go_client), built once, by test_helper.exs, before any test runs.
  # A cold build keeps every core busy for seconds, and CI's ASan jobs start
  # with no Go build cache. Built in each module's setup_all, three builds
  # ran beside the async tests and competed for the CPU with their timers,
  # on runners of three or four cores.

  @source Path.expand("../go_client", __DIR__)

  @doc """
  Builds the client unless the run leaves out the tests tagged `:go`
  (`--exclude go`, or `--only` without `:go`) or Go is not installed;
  `mix test` has applied those options to `config`. It applies `file:line`
  filters only later. A Go test that runs anyway gets the client from
  binary/0, which builds it then, or fails for want of Go.
  """
  def build_for_run!(config) do
    tagged? = fn filters, tag ->
      Enum.any?(List.wrap(filters), &(&1 == tag or match?({^tag, _}, &1)))
    end

    excluded? = tagged?.(config[:exclude], :go) or tagged?.(config[:exclude], :test)
    wanted? = tagged?.(config[:include], :go) or not excluded?
    if wanted? and System.find_executable("go"), do: build!()
    :ok
  end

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

  @doc "The client's binary, built now if build_for_run!/1 did not build it."
  def binary do
    case :persistent_term.get(__MODULE__, nil) do
      nil ->
        # One build even when several modules ask at once. The requester is
        # the caller: callers naming the same requester share the lock.
        :global.trans({__MODULE__, self()}, fn ->
          :persistent_term.get(__MODULE__, nil) || build!()
        end)

      binary ->
        binary
    end
  end
end
