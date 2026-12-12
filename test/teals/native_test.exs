defmodule Teals.NativeTest do
  # Starting separate VMs can interfere with timing-sensitive socket tests.
  use ExUnit.Case, async: false

  test "the NIF library builds and loads" do
    # The module's on_load loads the NIF; a failed load leaves it unloaded.
    assert {:module, Teals.Native} = Code.ensure_loaded(Teals.Native)
  end

  @tag :tmp_dir
  test "ML-DSA backs off after a failed native load and recovers", %{tmp_dir: dir} do
    # Use the real on_load callback in a separate VM with priv initially missing.
    app = Path.join(dir, "teals")
    ebin = Path.join(app, "ebin")
    File.mkdir_p!(ebin)

    for module <- [Teals.Native, Teals.MLDSA65] do
      File.cp!(:code.which(module), Path.join(ebin, "#{module}.beam"))
    end

    script = """
    alias Teals.MLDSA65
    [priv, destination, recovery] = System.argv()
    {:error, :unavailable} = MLDSA65.generate_key()
    File.ln_s!(priv, destination)
    # The library is available now, but a second operation must not retry yet.
    {:error, :unavailable} = MLDSA65.sign(make_ref(), "message")

    case recovery do
      "explicit" -> {:module, Teals.Native} = Code.ensure_loaded(Teals.Native)
      "expired" -> :persistent_term.put({MLDSA65, :retry_at}, System.monotonic_time(:millisecond) - 1)
    end

    {:ok, _, _} = MLDSA65.generate_key()
    """

    source = Application.app_dir(:teals, "priv")
    priv = Path.join(app, "priv")

    for recovery <- ["explicit", "expired"] do
      args = ["-pa", ebin, "-e", script, "--", source, priv, recovery]
      {output, status} = System.cmd("elixir", args, stderr_to_stdout: true)
      assert status == 0, output
      File.rm!(priv)
    end
  end
end
