# Tests that drive the `incus` or Docker CLI run only where it is installed.
missing = for cli <- [:incus, :docker], !System.find_executable("#{cli}"), do: cli
# Built before any test runs, so that its build never competes for the CPU
# with timing-bound tests; not built for runs that leave out the Go tests.
Teals.Test.GoClient.build_for_run!(ExUnit.configuration())
# Records the VM's freezes, which tests bounding wall time discount.
Teals.Test.Freezes.start()
# A release artifact (MIX_ENV=artifact) is built without the test-panic NIF;
# every other build has it.
nif = if Mix.env() == :artifact, do: [:test_panic], else: [:release_artifact]
# The load tests run alone, with `mise run load`.
ExUnit.start(exclude: [:load | missing ++ nif])
