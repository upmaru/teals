import Config

# Read only when developing this library, never by consumers: build the NIF
# from source instead of downloading a release artifact.
config :rustler_precompiled, :force_build, teals: true

# Adds Teals.Native.connection_panic/1 for the panic test. Development and test
# builds share priv/native, so both enable it.
config :teals, :native_features, ["test-panic"]

# native/teals_nif/asan.sh builds the NIF with AddressSanitizer into
# priv/asan and runs the tests with MIX_ENV=asan, which loads that library and
# builds none. Its own environment keeps it out of the test build.
if config_env() == :asan do
  config :teals, Teals.Native,
    skip_compilation?: true,
    load_from: {:teals, "priv/asan/teals_nif"}
end

# native/teals_nif/test_artifact.sh unpacks a release artifact, the stripped
# library a consumer downloads, into priv/artifact and runs the tests with
# MIX_ENV=artifact, which loads it as it is.
if config_env() == :artifact do
  config :teals, Teals.Native,
    skip_compilation?: true,
    load_from: {:teals, "priv/artifact/teals_nif"}
end
