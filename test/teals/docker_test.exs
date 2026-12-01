defmodule Teals.DockerTest do
  # The Docker CLI's hijacked streams through a raw takeover, the cases of
  # gate task 1.1 as regression tests. A Cowboy listener on Teals.Ranch, with
  # Teals.Cowboy.StreamHandler, serves the scripted engine of
  # Teals.Test.Docker, whose sessions write a last line only after stdin EOF.
  # Excluded where the Docker CLI is not installed.
  use ExUnit.Case, async: true

  alias Teals.Test.Docker

  @moduletag :docker
  @moduletag :tmp_dir
  @moduletag :capture_log

  @fixtures Path.expand("../fixtures", __DIR__)
  # Like the gateway's default identity: self-signed ECDSA P-384.
  @identity Path.join([@fixtures, "identity", "ec-p384"])
  @client Path.join([@fixtures, "client", "self-signed"])

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:cowboy)
    :ok
  end

  setup %{tmp_dir: dir} do
    {:ok, config} =
      Teals.config(
        certfile: Path.join(@identity, "cert.pem"),
        keyfile: Path.join(@identity, "key.pem"),
        verify: :request,
        alpn: ["http/1.1"]
      )

    ref = make_ref()
    dispatch = :cowboy_router.compile([{:_, [{:_, Docker.Engine, Docker.table(self())}]}])

    {:ok, _} =
      :ranch.start_listener(
        ref,
        Teals.Ranch,
        %{socket_opts: [ip: {127, 0, 0, 1}, port: 0, config: config]},
        :cowboy_clear,
        %{
          env: %{dispatch: dispatch},
          stream_handlers: [Teals.Cowboy.StreamHandler, :cowboy_stream_h]
        }
      )

    on_exit(fn -> :ranch.stop_listener(ref) end)
    %{env: Docker.env(:ranch.get_port(ref), dir, @identity, @client), dir: dir}
  end

  defp docker(ctx, args, input \\ nil), do: Docker.run(ctx.env, ctx.dir, args, input)

  @hello "hello (client EOF before output: true)\n"

  test "exec -i with redirected stdin, three times", ctx do
    for _run <- 1..3 do
      input = "hello world\n"

      assert {0, output, _} =
               docker(ctx, ["exec", "-i", "c", "sh", "-c", "cat; echo done"], input)

      assert output == input <> Docker.done(input)
    end
  end

  test "exec -i with 1 MiB of stdin", ctx do
    input = :crypto.strong_rand_bytes(1024 * 1024)
    assert {0, output, _} = docker(ctx, ["exec", "-i", "c", "sha256sum"], input)
    assert output == input <> Docker.done(input)
  end

  test "exec without stdin", ctx do
    assert {0, @hello, _} = docker(ctx, ["exec", "c", "echo", "hi"])
  end

  test "run -i with redirected stdin", ctx do
    input = "hello world\n"
    assert {0, output, _} = docker(ctx, ["run", "-i", "--rm", "test", "cat"], input)
    assert output == input <> Docker.done(input)
  end

  test "run without stdin", ctx do
    assert {0, @hello, _} = docker(ctx, ["run", "--rm", "test", "echo", "hi"])
  end

  test "attach with redirected stdin", ctx do
    input = "hello world\n"
    assert {0, output, _} = docker(ctx, ["attach", "c"], input)
    assert output == input <> Docker.done(input)
  end
end
