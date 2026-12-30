defmodule WA.Codec.Port do
  @moduledoc """
  One supervised Nim codec process. The worker owns the OS port, correlates
  request ids, and fails only in-flight callers if the executable exits.
  """
  use GenServer
  require Logger

  @call_timeout 10_000

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.fetch!(opts, :name))
  end

  def call(worker, cmd, payload, timeout \\ @call_timeout) do
    GenServer.call(worker, {:codec, cmd, payload}, timeout)
  catch
    :exit, {:timeout, _} -> {:error, :codec_timeout}
    :exit, {:noproc, _} -> {:error, :codec_unavailable}
    :exit, _ -> {:error, :codec_crash}
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    state = %{
      executable: Keyword.fetch!(opts, :executable),
      request_id: 0,
      port: nil,
      pending: %{}
    }

    {:ok, open_port(state)}
  end

  @impl true
  def handle_call({:codec, _cmd, _payload}, _from, %{port: nil} = state) do
    {:reply, {:error, :codec_unavailable}, state}
  end

  def handle_call({:codec, cmd, payload}, from, state) do
    request_id = rem(state.request_id + 1, 0x1_0000_0000)

    # `Port.command/2` accepts iodata, so the JSON payload (already iodata from
    # the encoder) is written without flattening it into a new binary first.
    envelope = [<<cmd::8, request_id::32-big>>, payload]

    pending = Map.put(state.pending, request_id, %{from: from, timer: nil})
    case Port.command(state.port, envelope) do
      true ->
        {:noreply, %{state | request_id: request_id, pending: pending}}

      false ->
        {:reply, {:error, :codec_unavailable}, %{state | pending: Map.delete(pending, request_id)}}
    end
  end

  @impl true
  def handle_info({port, {:data, <<status::8, request_id::32-big, payload::binary>>}}, %{port: port} = state) do
    case Map.pop(state.pending, request_id) do
      {nil, _} ->
        {:noreply, state}

      {%{from: from}, pending} ->
        reply =
          case status do
            0 -> {:ok, payload}
            _ -> {:error, {:codec_error, payload}}
          end

        GenServer.reply(from, reply)
        {:noreply, %{state | pending: pending}}
    end
  end

  def handle_info({port, {:data, garbage}}, %{port: port} = state) do
    Logger.error("codec worker received malformed response: #{inspect(garbage)}")
    {:noreply, state}
  end

  def handle_info({port, {:exit_status, status}}, %{port: port} = state) do
    Logger.error("Nim codec exited with status #{status}; restarting and failing #{map_size(state.pending)} in-flight calls")
    fail_pending(state.pending, {:error, :codec_crash})
    {:noreply, open_port(%{state | pending: %{}, port: nil})}
  end

  def handle_info({:EXIT, port, reason}, %{port: port} = state) when is_port(port) do
    Logger.error("Nim codec port terminated: #{inspect(reason)}")
    fail_pending(state.pending, {:error, :codec_crash})
    {:noreply, open_port(%{state | pending: %{}, port: nil})}
  end

  def handle_info(:reopen, %{port: nil} = state), do: {:noreply, open_port(state)}
  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    fail_pending(state.pending, {:error, :codec_crash})
    if state.port, do: Port.close(state.port)
    :ok
  end

  defp open_port(state) do
    executable = state.executable

    unless File.regular?(executable) do
      Logger.error("Nim codec executable not found at #{executable}")
      Process.send_after(self(), :reopen, 1000)
      %{state | port: nil}
    else
      port =
        Port.open({:spawn_executable, executable}, [
          :binary,
          {:packet, 4},
          :exit_status,
          :use_stdio
        ])

      %{state | port: port}
    end
  end

  defp fail_pending(pending, reason) do
    Enum.each(pending, fn {_id, %{from: from}} -> GenServer.reply(from, reason) end)
  end
end
