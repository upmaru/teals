defmodule Teals.Config do
  @moduledoc """
  A TLS 1.3 server configuration, built once by `Teals.config/1` and shared by
  every connection that uses it.

  The certificate's private key stays inside the native handle: it is not a
  field of this struct, so inspecting or logging a configuration never shows
  it.
  """

  @enforce_keys [:handle, :verify, :alpn, :close_timeout]
  defstruct @enforce_keys

  @typedoc "Client certificate verification mode."
  @type verify :: :none | :request | :optional | :required

  @opaque t :: %__MODULE__{
            handle: reference(),
            verify: verify(),
            alpn: [binary()],
            close_timeout: pos_integer()
          }

  @doc "The client certificate verification mode."
  @spec verify(t()) :: verify()
  def verify(%__MODULE__{verify: verify}), do: verify

  @doc "The ALPN protocols offered, in preference order."
  @spec alpn(t()) :: [binary()]
  def alpn(%__MODULE__{alpn: alpn}), do: alpn

  @doc "How long, in milliseconds, closing may take to flush queued data."
  @spec close_timeout(t()) :: pos_integer()
  def close_timeout(%__MODULE__{close_timeout: timeout}), do: timeout

  defimpl Inspect do
    import Inspect.Algebra

    def inspect(config, opts) do
      fields = [verify: config.verify, alpn: config.alpn, close_timeout: config.close_timeout]
      concat(["#Teals.Config<", to_doc(fields, opts), ">"])
    end
  end
end
