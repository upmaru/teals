import Config

# Read only when developing this library, never by consumers: build the NIF
# from source instead of downloading a release artifact.
config :rustler_precompiled, :force_build, teals: true

# Adds Teals.Native.connection_panic/1 for the panic test. Development and test
# builds share priv/native, so both enable it.
config :teals, :native_features, ["test-panic"]
