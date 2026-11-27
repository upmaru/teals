defmodule Teals.NativeTest do
  use ExUnit.Case, async: true

  test "the NIF library builds and loads" do
    # The module's on_load loads the NIF; a failed load leaves it unloaded.
    assert {:module, Teals.Native} = Code.ensure_loaded(Teals.Native)
  end
end
