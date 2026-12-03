defmodule Teals.CowboyTest do
  # Cowboy over Teals.Ranch, with and without Teals.Cowboy.StreamHandler,
  # against an OTP :ssl client speaking HTTP/1.1: the client certificate as
  # Cowboy and Plug report it, and the half_close switch on protocol upgrades.
  use ExUnit.Case, async: true

  # Clients and Cowboy log refused handshakes and stray messages.
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  @ca [cacertfile: Path.join([@fixtures, "ca", "cert.pem"])]

  defp pair(dir, name) do
    [
      certfile: Path.join([@fixtures, dir, name, "cert.pem"]),
      keyfile: Path.join([@fixtures, dir, name, "key.pem"])
    ]
  end

  defp leaf(pair) do
    [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(pair[:certfile]))
    der
  end

  defmodule CowboyHandler do
    # Replies with what Cowboy reports for the request.
    def init(req, state) do
      body = :erlang.term_to_binary({:cowboy_req.scheme(req), :cowboy_req.cert(req), req.pid})
      {:ok, :cowboy_req.reply(200, %{}, body, req), state}
    end
  end

  defmodule PlugHandler do
    # Replies with what Plug reports for the request.
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(conn, _opts) do
      body = :erlang.term_to_binary({conn.scheme, Plug.Conn.get_peer_data(conn).ssl_cert})
      Plug.Conn.send_resp(conn, 200, body)
    end
  end

  defmodule WebSocketHandler do
    # Reports how the WebSocket ends, and any message Cowboy passes on.
    def init(req, test), do: {:cowboy_websocket, req, test, %{idle_timeout: :infinity}}

    def websocket_handle(_frame, test), do: {:ok, test}

    def websocket_info(info, test) do
      send(test, {:websocket_info, info})
      {:ok, test}
    end

    def terminate(reason, _req, test) do
      send(test, {:websocket_terminate, reason})
      :ok
    end
  end

  defmodule RawHandler do
    # A raw takeover, as a gateway relays a hijacked stream: after the 101 the
    # connection process reads the socket itself, reports each message, and
    # replies once the client has ended writing.
    def init(req, test), do: {__MODULE__, req, test}

    def upgrade(%{pid: pid, streamid: stream} = req, env, __MODULE__, test) do
      headers = %{"connection" => "Upgrade", "upgrade" => "raw"}
      send(pid, {{pid, stream}, {:switch_protocol, headers, __MODULE__, test}})
      {:ok, req, env}
    end

    def takeover(_parent, _ref, socket, transport, _opts, _buffer, test) do
      :ok = transport.setopts(socket, active: :once)
      relay(socket, transport, test)
    end

    defp relay(socket, transport, test) do
      {ok, closed, error, _passive} = transport.messages()

      receive do
        {^ok, ^socket, _data} = message ->
          send(test, {:raw, message})
          :ok = transport.setopts(socket, active: :once)
          relay(socket, transport, test)

        {:teals_read_closed, ^socket} = message ->
          send(test, {:raw, message})
          send(test, {:raw_sent, transport.send(socket, "after read EOF")})
          transport.close(socket)

        {tag, ^socket} = message when tag == closed ->
          send(test, {:raw, message})

        {^error, ^socket, _reason} = message ->
          send(test, {:raw, message})
      end
    end
  end

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    :ok
  end

  # Starts a Cowboy listener on Teals.Ranch; returns its port.
  defp listen(server_opts, stream_handlers) do
    {:ok, config} = Teals.config(pair("identity", "ec-p256") ++ server_opts)
    ref = make_ref()

    dispatch =
      :cowboy_router.compile([
        {:_,
         [
           {"/cowboy", CowboyHandler, []},
           {"/plug", Plug.Cowboy.Handler, {PlugHandler, []}},
           {"/ws", WebSocketHandler, self()},
           {"/raw", RawHandler, self()}
         ]}
      ])

    protocol_opts = %{env: %{dispatch: dispatch}}

    protocol_opts =
      if stream_handlers,
        do: Map.put(protocol_opts, :stream_handlers, stream_handlers),
        else: protocol_opts

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config]},
        :cowboy_clear,
        protocol_opts
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    :ranch.get_port(ref)
  end

  @handlers [Teals.Cowboy.StreamHandler, :cowboy_stream_h]

  defp connect(port, opts \\ []) do
    base = [:binary, active: false, verify: :verify_none, versions: [:"tlsv1.3"]]
    {:ok, tls} = :ssl.connect(~c"localhost", port, base ++ opts, 5000)
    tls
  end

  # One keep-alive GET; returns the decoded body.
  defp get(tls, path) do
    :ok = :ssl.send(tls, "GET #{path} HTTP/1.1\r\nhost: localhost\r\n\r\n")
    {200, headers, rest} = response_head(tls)
    length = String.to_integer(headers["content-length"])
    :erlang.binary_to_term(read_exactly(tls, rest, length))
  end

  # A status line and headers, and any bytes read after them.
  defp response_head(tls, acc \\ "") do
    case :binary.split(acc, "\r\n\r\n") do
      [head, rest] ->
        ["HTTP/1.1 " <> status | lines] = String.split(head, "\r\n")
        {code, _} = Integer.parse(status)

        headers =
          for line <- lines, into: %{} do
            [name, value] = String.split(line, ":", parts: 2)
            {String.downcase(name), String.trim(value)}
          end

        {code, headers, rest}

      [_] ->
        {:ok, data} = :ssl.recv(tls, 0, 5000)
        response_head(tls, acc <> data)
    end
  end

  defp read_exactly(_tls, acc, length) when byte_size(acc) >= length, do: acc

  defp read_exactly(tls, acc, length) do
    {:ok, data} = :ssl.recv(tls, 0, 5000)
    read_exactly(tls, acc <> data, length)
  end

  describe "with the stream handler" do
    test "a client certificate reaches Cowboy and Plug on every keep-alive request" do
      port = listen([verify: :request], @handlers)
      client = pair("identity", "ec-p384")
      tls = connect(port, client)
      der = leaf(client)

      assert {"https", ^der, pid} = get(tls, "/cowboy")
      assert {:https, ^der} = get(tls, "/plug")
      assert {"https", ^der, ^pid} = get(tls, "/cowboy")
      assert {:https, ^der} = get(tls, "/plug")
    end

    test "a CA-issued certificate under verify: :optional" do
      port = listen([verify: :optional] ++ @ca, @handlers)
      client = pair("client", "issued")
      tls = connect(port, client)
      der = leaf(client)

      assert {"https", ^der, _} = get(tls, "/cowboy")
      assert {:https, ^der} = get(tls, "/plug")
    end

    test "an anonymous client: Cowboy reports :undefined and Plug nil" do
      port = listen([verify: :request], @handlers)
      tls = connect(port)

      assert {"https", :undefined, _} = get(tls, "/cowboy")
      assert {:https, nil} = get(tls, "/plug")
      assert {"https", :undefined, _} = get(tls, "/cowboy")
    end

    # OTP's client sends a P-521 certificate although the server offers no
    # scheme for it; the handshake takes the client as having none.
    test "a certificate the handshake did not accept is not reported" do
      port = listen([verify: :request], @handlers)
      tls = connect(port, pair("identity", "ec-p521"))

      assert {"https", :undefined, _} = get(tls, "/cowboy")
      assert {:https, nil} = get(tls, "/plug")
    end

    test "each connection reports its own certificate" do
      port = listen([verify: :request], @handlers)
      clients = for name <- ["ec-p384", "ed25519", "rsa2048"], do: pair("identity", name)
      conns = for client <- clients, do: {connect(port, client), leaf(client)}
      anonymous = connect(port)

      for _round <- 1..2, {tls, der} <- conns do
        assert {"https", ^der, _} = get(tls, "/cowboy")
        assert {:https, ^der} = get(tls, "/plug")
        assert {"https", :undefined, _} = get(anonymous, "/cowboy")
      end
    end

    # Only the switch itself: task 6.4 covers WebSockets. OTP's client sends
    # close_notify on close (its shutdown(:write) sends a bare TCP FIN), then
    # waits for ours.
    test "a WebSocket upgrade turns half-close off: close_notify ends it as closed" do
      port = listen([], @handlers)
      tls = connect(port)

      :ok =
        :ssl.send(tls, [
          "GET /ws HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\n",
          "upgrade: websocket\r\nsec-websocket-version: 13\r\n",
          "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        ])

      assert {101, %{"upgrade" => "websocket"}, ""} = response_head(tls)
      {:ok, _} = Task.start(fn -> :ssl.close(tls) end)

      assert_receive {:websocket_terminate, {:error, :closed}}, 5000
      refute_received {:websocket_info, _}
    end

    # Only that the switch leaves other upgrades alone: task 6.3 covers raw
    # takeovers, with a client that reads after its close_notify.
    test "a raw takeover keeps half-close: read EOF, and writing stays open" do
      port = listen([], @handlers)
      tls = connect(port)

      :ok =
        :ssl.send(tls, [
          "GET /raw HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\n",
          "upgrade: raw\r\n\r\n"
        ])

      assert {101, %{"upgrade" => "raw"}, ""} = response_head(tls)
      :ok = :ssl.send(tls, "stdin")
      assert_receive {:raw, {:teals, _socket, "stdin"}}, 5000
      {:ok, _} = Task.start(fn -> :ssl.close(tls) end)

      assert_receive {:raw, {:teals_read_closed, _socket}}, 5000
      assert_receive {:raw_sent, :ok}, 5000
    end
  end

  describe "without the stream handler" do
    test "no certificate is reported" do
      port = listen([verify: :request], nil)
      tls = connect(port, pair("identity", "ec-p384"))

      assert {"https", :undefined, _} = get(tls, "/cowboy")
      assert {:https, nil} = get(tls, "/plug")
    end
  end
end
