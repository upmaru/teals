defmodule Teals.Socket do
  @moduledoc """
  A TLS server socket, returned by `Teals.handshake/3`.

  It names the connection process, which owns the TCP socket and holds the TLS
  session, and the TCP socket itself. Its fields are private to `:teals`.
  """

  @enforce_keys [:pid, :tcp]
  defstruct @enforce_keys

  @type t :: %__MODULE__{pid: pid(), tcp: :gen_tcp.socket()}
end
