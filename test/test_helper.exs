# Tests that drive the `incus` or Docker CLI run only where it is installed.
missing = for cli <- [:incus, :docker], !System.find_executable("#{cli}"), do: cli
# Built before any test runs, so that its build never competes for the CPU
# with timing-bound tests.
Teals.Test.GoClient.build!()
# Records the VM's freezes, which tests bounding wall time discount.
Teals.Test.Freezes.start()
# The load tests run alone, with `mise run load`.
ExUnit.start(exclude: [:load | missing])
