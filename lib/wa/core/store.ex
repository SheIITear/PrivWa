defmodule WA.Core.Store do
  @moduledoc """
  Disk-backed DETS tables: device pairings, Signal public key material,
  offline queues and long-lived server/account keys.

  Reads and high-volume writes go straight to the DETS table processes /
  ETS mirror instead of funnelling every operation through one GenServer:

    * small hot tables (`signal`, `devices`, `config`, `queues`) are mirrored
      in ETS for lock-free reads; writes to them are serialized through this
      GenServer so the mirror and DETS stay consistent
    * large tables (`media`, `accounts`, `groups`, `newsletters`) are read and
      written directly via DETS (each DETS table is its own process, so
      independent tables no longer block each other)

  Writes are not `dets.sync`ed individually (that fsyncs on every message /
  media chunk); all tables are synced periodically (`@sync_interval`) and on
  graceful shutdown.
  """

  use GenServer

  @tables %{
    devices: :wa_devices,
    signal: :wa_signal,
    queues: :wa_queues,
    accounts: :wa_accounts,
    config: :wa_config,
    groups: :wa_groups,
    media: :wa_media,
    newsletters: :wa_newsletters
  }

  @cached_tables [:signal, :devices, :config, :queues]
  @cache :wa_store_cache
  @dirty :wa_store_dirty
  @sync_interval 5_000

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  def get(table, key) do
    if table in @cached_tables do
      :ets.lookup_element(@cache, {table, key}, 2, nil)
    else
      case :dets.lookup(fetch_table!(table), key) do
        [{^key, value}] -> value
        [] -> nil
      end
    end
  end

  def put(table, key, value) do
    if table in @cached_tables do
      :ets.insert(@cache, {{table, key}, value})
      mark_dirty(table, key)
    else
      :ok = :dets.insert(fetch_table!(table), {key, value})
    end
  end

  def delete(table, key) do
    if table in @cached_tables do
      :ets.delete(@cache, {table, key})
      mark_dirty(table, key)
    else
      :ok = :dets.delete(fetch_table!(table), key)
    end
  end

  def all(table) do
    if table in @cached_tables do
      :ets.match_object(@cache, {{table, :_}, :_})
      |> Enum.map(fn {{_, key}, value} -> {key, value} end)
    else
      :dets.foldl(fn entry, acc -> [entry | acc] end, [], fetch_table!(table))
    end
  end

  def clear(table) do
    if table in @cached_tables do
      GenServer.call(__MODULE__, {:clear, table})
    else
      :ok = :dets.delete_all_objects(fetch_table!(table))
    end
  end

  def put_device(device), do: put(:devices, device["jid"], device)
  def get_device(jid), do: get(:devices, jid)
  def list_devices, do: all(:devices)

  def enqueue(jid, item) do
    GenServer.call(__MODULE__, {:enqueue, jid, item})
  end

  def take_queue(jid), do: GenServer.call(__MODULE__, {:take_queue, jid})
  def peek_queue(jid), do: get(:queues, jid) || []
  def queue_size(jid), do: length(peek_queue(jid))

  @impl true
  def init(:ok) do
    dir =
      Application.get_env(:privwa, :data_dir) ||
        case :code.priv_dir(:privwa) do
          path when is_list(path) -> Path.join(List.to_string(path), "data")
          _ -> Path.expand("../../../priv/data", __DIR__)
        end

    File.mkdir_p!(dir)

    for {_logical, table} <- @tables do
      path = dir |> Path.join(Atom.to_string(table)) |> String.to_charlist()
      {:ok, _} = :dets.open_file(table, file: path, type: :set, repair: true)
    end

    if :ets.whereis(@cache) == :undefined do
      :ets.new(@cache, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    if :ets.whereis(@dirty) == :undefined do
      :ets.new(@dirty, [:named_table, :public, :set, write_concurrency: true, decentralized_counters: true])
    end

    # Presence subscriptions (bag: {target_user_jid, subscriber_device_jid})
    # and last presence state (set: {user_jid, available?, t}).
    if :ets.whereis(:wa_presence_subs) == :undefined do
      :ets.new(:wa_presence_subs, [:named_table, :public, :bag, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    if :ets.whereis(:wa_presence_state) == :undefined do
      :ets.new(:wa_presence_state, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    # Per device-pair addressing domain (PN vs LID) chosen for 1:1 delivery:
    # {{canonical_device_a, canonical_device_b}, :pn | :lid}. A Signal session
    # established in one domain (from the recipient's perspective) must be
    # answered with the sender attributed in that same domain.
    if :ets.whereis(:wa_addr_domain) == :undefined do
      :ets.new(:wa_addr_domain, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    # Preload the hot tables so reads never touch DETS/GenServer.
    for logical <- @cached_tables do
      table = fetch_table!(logical)

      :dets.foldl(
        fn {key, value}, _acc ->
          :ets.insert(@cache, {{logical, key}, value})
          nil
        end,
        nil,
        table
      )
    end

    Process.send_after(self(), :sync, @sync_interval)
    {:ok, %{dir: dir}}
  end

  @impl true
  def handle_call({:clear, logical}, _from, state) do
    table = fetch_table!(logical)
    :ok = :dets.delete_all_objects(table)
    :ets.match_delete(@cache, {{logical, :_}, :_})
    :ets.match_delete(@dirty, {{logical, :_}, :_})
    {:reply, :ok, state}
  end

  def handle_call({:enqueue, jid, item}, _from, state) do
    queue = :ets.lookup_element(@cache, {:queues, jid}, 2, [])
    new_queue = queue ++ [item]
    :ets.insert(@cache, {{:queues, jid}, new_queue})
    mark_dirty(:queues, jid)
    {:reply, length(new_queue), state}
  end

  def handle_call({:take_queue, jid}, _from, state) do
    case :ets.lookup(@cache, {:queues, jid}) do
      [{_, []}] ->
        {:reply, [], state}

      [{_, queue}] ->
        :ets.delete(@cache, {:queues, jid})
        mark_dirty(:queues, jid)
        {:reply, queue, state}

      [] ->
        {:reply, [], state}
    end
  end

  @impl true
  def handle_info(:sync, state) do
    flush_dirty()

    for {_logical, table} <- @tables do
      if :dets.info(table) != :undefined, do: _ = :dets.sync(table)
    end

    Process.send_after(self(), :sync, @sync_interval)
    {:noreply, state}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp mark_dirty(logical, key) do
    :ets.insert(@dirty, {{logical, key}, :erlang.unique_integer([:monotonic])})
    :ok
  end

  defp flush_dirty do
    for {{logical, key} = entry, stamp} <- :ets.tab2list(@dirty) do
      table = fetch_table!(logical)

      case :ets.lookup(@cache, entry) do
        [{^entry, value}] -> :ok = :dets.insert(table, {key, value})
        [] -> :ok = :dets.delete(table, key)
      end

      :ets.delete_object(@dirty, {entry, stamp})
    end

    :ok
  end

  defp fetch_table!(logical) do
    case Map.fetch(@tables, logical) do
      {:ok, table} -> table
      :error -> raise ArgumentError, "unknown store table #{inspect(logical)}"
    end
  end

  @impl true
  def terminate(_reason, _state) do
    flush_dirty()

    for {_logical, table} <- @tables do
      if :dets.info(table) != :undefined do
        _ = :dets.sync(table)
        :dets.close(table)
      end
    end

    :ok
  end
end
