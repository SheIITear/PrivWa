defmodule WA.Core.Telemetry do
  @moduledoc """
  In-memory metrics, bandwidth aggregator and capped ring buffer of decoded
  stanzas.

  Hot-path counters are lock-free (`:counters`), codec latency samples live in
  an `:atomics` ring and connection state is a public ETS table, so writers
  never message this process. Only the stanza ring buffer is serialized here.
  """
  use GenServer

  @ring_size 200
  @latency_window 1_000
  @topic "traffic:firehose"

  # Bandwidth history: 60 samples, each the average of 5 one-second ticks.
  @history_size 60
  @history_ticks 5

  # `:counters` slot indexes.
  @rx_bytes 1
  @tx_bytes 2
  @messages 3
  @codec_total 4
  @codec_errors 5

  @counters_key {__MODULE__, :counters}
  @latency_key {__MODULE__, :latency}

  @metrics :wa_metrics
  @state :wa_state
  @connections :wa_connections

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  def record_bytes(:rx, n) when is_integer(n) and n > 0,
    do: :counters.add(counters(), @rx_bytes, n)

  def record_bytes(:tx, n) when is_integer(n) and n > 0,
    do: :counters.add(counters(), @tx_bytes, n)

  def record_bytes(_, _), do: :ok

  def record_codec(_op, us, ok) when is_integer(us) do
    counters = counters()
    :counters.add(counters, @codec_total, 1)
    unless ok, do: :counters.add(counters, @codec_errors, 1)
    sample_latency(latency(), us)
    :ok
  end

  def record_codec(_op, _us, ok) do
    counters = counters()
    :counters.add(counters, @codec_total, 1)
    unless ok, do: :counters.add(counters, @codec_errors, 1)
    :ok
  end

  def record_message(_direction), do: :counters.add(counters(), @messages, 1)

  def record_stanza(entry) when is_map(entry) do
    GenServer.cast(__MODULE__, {:stanza, entry})
  end

  def reset, do: GenServer.call(__MODULE__, :reset)

  @doc """
  Lock-free metrics snapshot (reads counters/atomics/ETS directly in the caller
  process). Previously this was a GenServer.call that also recomputed and sorted
  the 1000-sample latency ring inside the single Telemetry process, serializing
  `/api/stats` callers behind stanza accounting.
  """
  def summary do
    case :ets.lookup(@state, :rates) do
      [{:rates, {started_at, rx_rate, tx_rate, msg_rate}}] ->
        snapshot_values(started_at, rx_rate, tx_rate, msg_rate)

      _ ->
        snapshot_values(System.monotonic_time(:millisecond), 0.0, 0.0, 0.0)
    end
  end

  @doc "Bandwidth over the last 5 minutes as `{rx_kbps, tx_kbps}` samples, oldest first."
  def history do
    case :ets.lookup(@state, :history) do
      [{:history, samples}] -> samples
      _ -> []
    end
  end

  def recent(limit \\ 50, jid \\ nil), do: GenServer.call(__MODULE__, {:recent, limit, jid})

  def subscribe, do: Phoenix.PubSub.subscribe(WA.PubSub, @topic)

  def connection_up(jid) when is_binary(jid) do
    :ets.insert(@connections, {jid, true})
    :ok
  end

  def connection_down(jid) when is_binary(jid) do
    :ets.delete(@connections, jid)
    :ok
  end

  def connected_jids, do: :ets.tab2list(@connections) |> Enum.map(&elem(&1, 0))

  defp counters, do: :persistent_term.get(@counters_key)
  defp latency, do: :persistent_term.get(@latency_key)

  defp sample_latency(atomics, us) do
    slot = rem(:atomics.add_get(atomics, 1, 1) - 1, @latency_window)
    :atomics.put(atomics, slot + 2, us)
    :ok
  end

  @impl true
  def init(:ok) do
    Process.flag(:trap_exit, true)

    :ets.new(@metrics, [
      :named_table,
      :public,
      :set,
      read_concurrency: true,
      write_concurrency: true,
      decentralized_counters: true
    ])

    :ets.new(@state, [:named_table, :public, :set, read_concurrency: true])

    :ets.new(@connections, [
      :named_table,
      :public,
      :set,
      read_concurrency: true,
      write_concurrency: true,
      decentralized_counters: true
    ])

    :persistent_term.put(@counters_key, :counters.new(5, [:write_concurrency]))
    :persistent_term.put(@latency_key, :atomics.new(@latency_window + 1, signed: true))

    state = %{
      started_at: System.monotonic_time(:millisecond),
      rx_rate: 0.0,
      tx_rate: 0.0,
      msg_rate: 0.0,
      last_rx: 0,
      last_tx: 0,
      last_msg: 0,
      ring: [],
      ticks: [],
      history: [],
      next_seq: 1
    }

    :ets.insert(@state, {:summary, snapshot(state)})

    :ets.insert(
      @state,
      {:rates, {state.started_at, state.rx_rate, state.tx_rate, state.msg_rate}}
    )

    Process.send_after(self(), :tick, 1000)
    {:ok, state}
  end

  @impl true
  def handle_cast({:stanza, entry}, state) do
    seq = state.next_seq
    node = entry[:node]

    type =
      if is_map(node) do
        get_in(node, ["attrs", "type"]) || get_in(node, ["attrs", "xmlns"]) || ""
      else
        ""
      end

    full =
      entry
      |> Map.put_new(
        :timestamp,
        DateTime.utc_now() |> DateTime.truncate(:millisecond) |> DateTime.to_iso8601()
      )
      |> Map.put(:seq, seq)
      |> Map.put(:type, type)
      |> Map.put_new(:bytes, 0)
      |> Map.put_new(:codec_us, 0)

    ring = [full | state.ring] |> Enum.take(@ring_size)
    log_traffic_file(full)
    Phoenix.PubSub.broadcast(WA.PubSub, @topic, {:stanza, full})
    WA.Features.Webhook.notify(full)
    {:noreply, %{state | ring: ring, next_seq: seq + 1}}
  end

  # Optional append-only JSONL of every decoded stanza (in + out), enabled by
  # WA_TRAFFIC_LOG=/path/to/file. The handle is kept open for the lifetime of
  # this process (opening/closing per stanza is a major bottleneck).
  defp log_traffic_file(entry) do
    case System.get_env("WA_TRAFFIC_LOG") do
      nil ->
        :ok

      "" ->
        :ok

      path ->
        key = {:traffic_fd, path}

        fd =
          case Process.get(key) do
            nil ->
              case File.open(path, [:append, :utf8]) do
                {:ok, io} ->
                  Process.put(key, io)
                  io

                _ ->
                  nil
              end

            io ->
              io
          end

        if fd do
          try do
            IO.binwrite(fd, [JSON.encode!(entry), "\n"])
          rescue
            _ -> :ok
          end
        end
    end
  end

  @impl true
  def handle_call(:reset, _from, state) do
    :persistent_term.put(@counters_key, :counters.new(5, [:write_concurrency]))
    :persistent_term.put(@latency_key, :atomics.new(@latency_window + 1, signed: true))

    fresh = %{
      state
      | rx_rate: 0.0,
        tx_rate: 0.0,
        msg_rate: 0.0,
        last_rx: 0,
        last_tx: 0,
        last_msg: 0,
        ring: [],
        ticks: [],
        history: [],
        next_seq: 1
    }

    :ets.insert(@state, {:history, []})
    :ets.insert(@state, {:summary, snapshot(fresh)})

    :ets.insert(
      @state,
      {:rates, {fresh.started_at, fresh.rx_rate, fresh.tx_rate, fresh.msg_rate}}
    )

    {:reply, :ok, fresh}
  end

  def handle_call(:summary, _from, state) do
    snap = snapshot(state)
    :ets.insert(@state, {:summary, snap})
    {:reply, snap, state}
  end

  def handle_call({:recent, limit, jid}, _from, state) do
    limit = limit |> max(1) |> min(@ring_size)

    rows =
      state.ring
      |> Enum.filter(fn entry ->
        is_nil(jid) or entry[:jid] == jid or entry[:from] == jid or entry[:to] == jid
      end)
      |> Enum.take(limit)
      |> Enum.reverse()

    {:reply, rows, state}
  end

  @impl true
  def handle_info(:tick, state) do
    c = counters()
    rx_total = :counters.get(c, @rx_bytes)
    tx_total = :counters.get(c, @tx_bytes)
    msg_total = :counters.get(c, @messages)

    state = %{
      state
      | rx_rate: (rx_total - state.last_rx) / 1024.0,
        tx_rate: (tx_total - state.last_tx) / 1024.0,
        msg_rate: (msg_total - state.last_msg) * 1.0,
        last_rx: rx_total,
        last_tx: tx_total,
        last_msg: msg_total
    }

    :ets.insert(@state, {:summary, snapshot(state)})

    :ets.insert(
      @state,
      {:rates, {state.started_at, state.rx_rate, state.tx_rate, state.msg_rate}}
    )

    Process.send_after(self(), :tick, 1000)
    {:noreply, record_history(state)}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp record_history(state) do
    ticks = [{state.rx_rate, state.tx_rate} | state.ticks]

    if length(ticks) < @history_ticks do
      %{state | ticks: ticks}
    else
      {rx, tx} = Enum.unzip(ticks)
      sample = {average(rx), average(tx)}
      history = Enum.take(state.history ++ [sample], -@history_size)
      :ets.insert(@state, {:history, history})
      %{state | ticks: [], history: history}
    end
  end

  defp average(values), do: Float.round(Enum.sum(values) / length(values), 2)

  @impl true
  def terminate(_reason, _state) do
    :persistent_term.erase(@counters_key)
    :persistent_term.erase(@latency_key)
    :ok
  end

  defp snapshot(state) do
    snapshot_values(state.started_at, state.rx_rate, state.tx_rate, state.msg_rate)
  end

  defp snapshot_values(started_at, rx_rate, tx_rate, msg_rate) do
    c = counters()
    latency = latency()
    count = min(:atomics.get(latency, 1), @latency_window)
    sorted = latency |> latency_samples(count) |> Enum.sort()
    rx_total = :counters.get(c, @rx_bytes)
    tx_total = :counters.get(c, @tx_bytes)

    %{
      active_connections: :ets.info(@connections, :size),
      rx_total: rx_total,
      tx_total: tx_total,
      total_bytes: rx_total + tx_total,
      rx_kbps: Float.round(rx_rate, 2),
      tx_kbps: Float.round(tx_rate, 2),
      msg_total: :counters.get(c, @messages),
      msg_per_sec: Float.round(msg_rate, 2),
      codec_total: :counters.get(c, @codec_total),
      codec_errors: :counters.get(c, @codec_errors),
      codec_p50_us: percentile(sorted, 0.50),
      codec_p95_us: percentile(sorted, 0.95),
      uptime_ms: System.monotonic_time(:millisecond) - started_at
    }
  end

  defp latency_samples(_atomics, 0), do: []

  defp latency_samples(atomics, count) do
    Enum.map(0..(count - 1), &:atomics.get(atomics, &1 + 2))
  end

  def percentile([], _p), do: 0

  def percentile(sorted, p) do
    index = ((length(sorted) - 1) * p) |> round()
    Enum.at(sorted, index) || 0
  end
end
