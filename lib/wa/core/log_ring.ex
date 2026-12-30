defmodule WA.Core.LogRing do
  @moduledoc """
  In-memory ring buffer of recent server log lines, broadcast over PubSub so
  the admin dashboard can show a live CLI/console output view.
  """

  use GenServer

  @max_entries 300
  @topic "logs"

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  @doc "Recent log entries, oldest first."
  def recent(limit \\ @max_entries), do: GenServer.call(__MODULE__, {:recent, limit})

  @doc "Drop all buffered entries."
  def clear, do: GenServer.call(__MODULE__, :clear)

  @doc "Subscribe the calling process to new log entries."
  def subscribe, do: Phoenix.PubSub.subscribe(WA.PubSub, @topic)

  @doc "Append a log line (called from the logger handler)."
  def push(level, message) do
    if Process.whereis(__MODULE__) do
      GenServer.cast(__MODULE__, {:push, level, message})
    end

    :ok
  end

  @impl true
  def init(:ok) do
    _ = :logger.add_handler(:wa_ui_log, WA.Core.LogHandler, %{level: :info})
    {:ok, %{entries: [], seq: 0}}
  end

  @impl true
  def handle_cast({:push, level, message}, state) do
    seq = state.seq + 1
    time = System.system_time(:millisecond)
    entry = %{seq: seq, level: level, message: message, time: time}
    entries = [entry | state.entries] |> Enum.take(@max_entries)
    Phoenix.PubSub.broadcast(WA.PubSub, @topic, {:log, entry})
    {:noreply, %{state | entries: entries, seq: seq}}
  end

  @impl true
  def handle_call({:recent, limit}, _from, state) do
    {:reply, state.entries |> Enum.reverse() |> Enum.take(limit), state}
  end

  def handle_call(:clear, _from, state), do: {:reply, :ok, %{state | entries: []}}
end

defmodule WA.Core.LogHandler do
  @moduledoc false
  # Erlang logger handler that forwards log events into WA.Core.LogRing.

  def log(event, _config) do
    try do
      WA.Core.LogRing.push(event.level, format(event))
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
  end

  defp format(%{msg: msg}) do
    case msg do
      {:string, chardata} -> IO.chardata_to_string(chardata)
      {:report, report} -> inspect(report, limit: 20, printable_limit: 400)
      other -> inspect(other, limit: 20, printable_limit: 400)
    end
  end
end
