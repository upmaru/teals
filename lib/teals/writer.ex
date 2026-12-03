defmodule Teals.Writer do
  @moduledoc false
  # Does the blocking :gen_tcp.send for one connection, so the connection
  # process never blocks on the socket and keeps reading while the peer is
  # slow to read. Ciphertext arrives in the order the connection produced it
  # and leaves in that order. Each send is acknowledged with its size; the
  # first failed send is reported and ends the writer.
  #
  # Linked to the connection process: if that process dies, so does the writer.

  @spec start_link(:gen_tcp.socket()) :: pid()
  def start_link(tcp) do
    connection = self()
    :proc_lib.spawn_link(fn -> loop(connection, tcp) end)
  end

  @spec write(pid(), iodata()) :: :ok
  def write(writer, data) do
    send(writer, {:write, data})
    :ok
  end

  # Shuts down the TCP write side after everything written before.
  @spec shutdown(pid()) :: :ok
  def shutdown(writer) do
    send(writer, :shutdown)
    :ok
  end

  defp loop(connection, tcp) do
    receive do
      :shutdown ->
        :gen_tcp.shutdown(tcp, :write)
        loop(connection, tcp)

      {:write, data} ->
        case :gen_tcp.send(tcp, data) do
          :ok ->
            send(connection, {:written, self(), IO.iodata_length(data)})
            loop(connection, tcp)

          {:error, reason} ->
            send(connection, {:write_error, self(), reason})
        end
    end
  end
end
