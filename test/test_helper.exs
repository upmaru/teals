# Tests that drive the `incus` or Docker CLI run only where it is installed.
missing = for cli <- [:incus, :docker], !System.find_executable("#{cli}"), do: cli
# The load tests run alone, with `mise run load`.
ExUnit.start(exclude: [:load | missing])
