defmodule Teals.Test.Freezes do
  @moduledoc false
  # Whole-VM freezes. A process at maximum priority wakes every 10 ms and
  # records each wake-up late by 20 ms or more: then no scheduler ran it, which
  # happens when the OS gives the VM's threads no CPU (a loaded CI runner).
  # Timers count that time, so a test bounding how long something takes
  # discounts it, and the suite ends with a list of the longest freezes.

  @table __MODULE__
  @tick 10
  @late 20
  @reported 100

  @doc "Starts the watchdog; called once by test_helper.exs."
  def start do
    parent = self()

    spawn(fn ->
      Process.flag(:priority, :max)
      :ets.new(@table, [:named_table, :public, :ordered_set])
      :ets.insert(@table, {:last, now()})
      send(parent, :ready)
      watch()
    end)

    receive do: (:ready -> :ok)
    ExUnit.after_suite(fn _ -> report() end)
  end

  @doc """
  Milliseconds since `started` (monotonic milliseconds), less the time the VM
  was frozen meanwhile.
  """
  def running_since(started) do
    finished = now()
    finished - started - frozen(started, finished)
  end

  # Milliseconds the VM was frozen between the two times, once the watchdog
  # has woken after the later one.
  defp frozen(from, to) do
    if :ets.lookup_element(@table, :last, 2) < to do
      Process.sleep(1)
      frozen(from, to)
    else
      for {start, late} when is_integer(start) <- :ets.tab2list(@table), reduce: 0 do
        sum -> sum + max(0, min(start + late, to) - max(start, from))
      end
    end
  end

  defp watch do
    slept = now()
    Process.sleep(@tick)
    woke = now()
    late = woke - slept - @tick
    if late >= @late, do: :ets.insert(@table, {slept + @tick, late})
    :ets.insert(@table, {:last, woke})
    watch()
  end

  defp report do
    freezes =
      for {start, late} when is_integer(start) and late >= @reported <- :ets.tab2list(@table),
          do: late

    if freezes != [] do
      longest = freezes |> Enum.sort(:desc) |> Enum.take(5) |> Enum.map_join(", ", &"#{&1} ms")
      IO.puts("\nVM freezes over #{@reported} ms: #{length(freezes)}; the longest #{longest}")
    end
  end

  defp now, do: System.monotonic_time(:millisecond)
end
