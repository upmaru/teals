import Config

# Read only when developing this library, never by consumers: build the NIF
# from source instead of downloading a release artifact.
config :rustler_precompiled, :force_build, teals: true
