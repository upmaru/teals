defmodule Teals.Socket do
  @moduledoc """
  A TLS server socket, returned by `Teals.handshake/3`.

  It names the connection process, which owns the TCP socket and holds the TLS
  session, and the TCP socket itself. Its fields are private to `:teals`.
  """

  @enforce_keys [:pid, :tcp]
  defstruct @enforce_keys ++ [notifications: :teals]

  @type t :: %__MODULE__{pid: pid(), tcp: :gen_tcp.socket(), notifications: :teals | :ssl}

  @doc false
  def message_tags(%__MODULE__{notifications: :ssl}) do
    %{
      data: :ssl,
      read_closed: :ssl_closed,
      closed: :ssl_closed,
      error: :ssl_error,
      passive: :ssl_passive
    }
  end

  def message_tags(%__MODULE__{notifications: :teals}) do
    %{
      data: :teals,
      read_closed: :teals_read_closed,
      closed: :teals_closed,
      error: :teals_error,
      passive: :teals_passive
    }
  end
end
