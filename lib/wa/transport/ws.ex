defmodule WA.Transport.WS do

  require Logger
  alias WA.Core.Telemetry

  @behaviour WebSock

  @impl true
  def init(:ok) do
    case DynamicSupervisor.start_child(WA.SessionSupervisor, {WA.Session, ws: self()}) do
      {:ok, pid} ->
        Process.monitor(pid)
        Logger.info("WS: session started (#{inspect(pid)})")
        {:ok, %{session: pid}}

      {:error, reason} ->
        Logger.error("WS: failed to start session: #{inspect(reason)}")
        {:stop, :normal, 1011, "session failed", %{}}
    end
  end

  @impl true
  def handle_in({data, [opcode: :binary]}, state) do
    Telemetry.record_bytes(:rx, byte_size(data))
    WA.Session.ws_binary(state.session, data)
    {:ok, state}
  end

  def handle_in({_data, [opcode: :text]}, state) do
    {:stop, :normal, 1003, "binary only", state}
  end

  @impl true
  def handle_info({:push, frame}, state) do
    {:push, [{:binary, frame}], state}
  end

  def handle_info({:DOWN, _, :process, _pid, reason}, state) do
    Logger.debug("WS: session down (#{inspect(reason)}), closing")
    {:stop, :normal, {1000, "session ended"}, state}
  end

  def handle_info(_msg, state), do: {:ok, state}

  @impl true
  def terminate(_reason, _state), do: :ok
end
