defmodule WA.Core.SysInfo do
  @moduledoc """
  Host + BEAM resource snapshot for the admin dashboard: OS process info,
  RAM usage (BEAM + host), CPU/load average, uptime and the top BEAM processes.
  """

  @doc """
  Returns a snapshot map of OS process, memory, CPU and load metrics.

  Options:
    * `:top_procs` — include the top-8 BEAM processes by memory (default true;
      pass false on fast refresh ticks since it walks every process).
  """
  @base_cache_ttl_ms 1000
  @top_cache_ttl_ms 2000

  def snapshot(opts \\ []) do
    base = cached(:base, @base_cache_ttl_ms, fn -> compute_base() end)

    top =
      if Keyword.get(opts, :top_procs, true),
        do: cached(:top_procs, @top_cache_ttl_ms, fn -> top_processes(8) end),
        else: []

    Map.put(base, :top_procs, top)
  end

  # Short-lived cache: SysInfo.snapshot/1 runs on every dashboard render/tick
  # and walking every BEAM process (top_processes/1) costs milliseconds.
  defp cached(key, ttl_ms, fun) do
    k = {__MODULE__, :cache, key}
    now = System.monotonic_time(:millisecond)

    case :persistent_term.get(k, nil) do
      {ts, value} when now - ts < ttl_ms ->
        value

      _ ->
        value = fun.()
        :persistent_term.put(k, {now, value})
        value
    end
  end

  defp compute_base do
    ensure_os_mon()
    static = static_info()
    mem = :erlang.memory()
    {os_total, os_free, os_avail} = os_memory()
    {cpu_util, load1, load5, load15} = cpu()

    %{
      os_pid: static.os_pid,
      hostname: static.hostname,
      os_type: static.os_type,
      elixir: static.elixir,
      otp: static.otp,
      erts: static.erts,
      schedulers: static.schedulers,
      process_count: :erlang.system_info(:process_count),
      run_queue: :erlang.statistics(:run_queue),
      mem_total: mem[:total],
      mem_processes: mem[:processes],
      mem_binary: mem[:binary],
      mem_ets: mem[:ets],
      mem_system: mem[:system],
      os_mem_total: os_total,
      os_mem_free: os_free,
      os_mem_available: os_avail,
      cpu_util: cpu_util,
      load1: load1,
      load5: load5,
      load15: load15
    }
  end

  # Values that never change for the lifetime of the VM — computed once.
  defp static_info do
    case :persistent_term.get({__MODULE__, :static}, nil) do
      nil ->
        info = %{
          os_pid: System.pid(),
          hostname: hostname(),
          os_type: os_type(),
          elixir: System.version(),
          otp: to_string(:erlang.system_info(:otp_release)),
          erts: short_erts(),
          schedulers: :erlang.system_info(:schedulers_online)
        }

        :persistent_term.put({__MODULE__, :static}, info)
        info

      info ->
        info
    end
  end

  @doc "Top N BEAM processes by memory, as `%{name, memory, reductions, pid}`."
  def top_processes(n \\ 8) do
    Process.list()
    |> Enum.flat_map(fn pid ->
      case Process.info(pid, [:memory, :reductions, :registered_name]) do
        [memory: memory, reductions: reds, registered_name: name] when is_integer(memory) ->
          [%{name: proc_name(pid, name), memory: memory, reductions: reds}]

        _ ->
          []
      end
    end)
    |> Enum.sort_by(& &1.memory, :desc)
    |> Enum.take(n)
  end

  # cpu_sup/memsup come from the :os_mon application; start it on first use
  # (it may not be running when the code is hot-reloaded into a live VM).
  defp ensure_os_mon do
    case :persistent_term.get({__MODULE__, :os_mon}, nil) do
      :ok ->
        :ok

      _ ->
        _ = Application.ensure_all_started(:os_mon)
        :persistent_term.put({__MODULE__, :os_mon}, :ok)
        :ok
    end
  end

  defp proc_name(_pid, name) when is_atom(name) and name != nil, do: Atom.to_string(name)
  defp proc_name(pid, _), do: "#PID<#{:erlang.pid_to_list(pid) |> List.to_string()}>"

  @doc "Host memory as `{total_bytes, free_bytes, available_bytes}` (nil if unavailable)."
  def os_memory do
    try do
      data = apply(:memsup, :get_system_memory_data, [])
      total = data[:system_total_memory] || data[:total_memory]
      free = data[:free_memory]
      avail = data[:available_memory] || free
      {total, free, avail}
    rescue
      _ -> {nil, nil, nil}
    catch
      _, _ -> {nil, nil, nil}
    end
  end

  @doc "CPU utilisation (%) and load averages 1/5/15 (nil if unavailable)."
  def cpu do
    {util, l1, l5, l15} =
      try do
        {u, a1, a5, a15} = try_cpu_util()

        {u, load_avg(a1) || load_avg_file(0), load_avg(a5) || load_avg_file(1),
         load_avg(a15) || load_avg_file(2)}
      rescue
        _ -> {nil, load_avg_file(0), load_avg_file(1), load_avg_file(2)}
      catch
        _, _ -> {nil, load_avg_file(0), load_avg_file(1), load_avg_file(2)}
      end

    {util, l1, l5, l15}
  end

  # Compute real CPU % over the interval since the previous snapshot from /proc/stat
  # (cpu_sup.util/0 averages over its own ~60s sample window, so 1s ticks looked frozen).
  defp try_cpu_util do
    l1 =
      try do
        apply(:cpu_sup, :avg1, [])
      rescue
        _ -> nil
      catch
        _, _ -> nil
      end

    l5 =
      try do
        apply(:cpu_sup, :avg5, [])
      rescue
        _ -> nil
      catch
        _, _ -> nil
      end

    l15 =
      try do
        apply(:cpu_sup, :avg15, [])
      rescue
        _ -> nil
      catch
        _, _ -> nil
      end

    case File.read("/proc/stat") do
      {:ok, data} ->
        [line | _] = String.split(data, "\n", trim: true)

        nums =
          line
          |> String.split(~r/\s+/, trim: true)
          |> Enum.drop(1)
          |> Enum.map(&String.to_integer/1)

        total = Enum.sum(nums)
        idle = Enum.at(nums, 3, 0) + Enum.at(nums, 4, 0)
        prev_key = {__MODULE__, :proc_stat_prev}

        util =
          case :persistent_term.get(prev_key, nil) do
            {pt, pi} when total > pt ->
              Float.round(
                min(max((total - pt - (idle - pi)) / max(total - pt, 1) * 100.0, 0.0), 100.0),
                1
              )

            _ ->
              0.0
          end

        :persistent_term.put(prev_key, {total, idle})
        {util, l1, l5, l15}

      _ ->
        u = apply(:cpu_sup, :util, [])
        {to_float(u), l1, l5, l15}
    end
  end

  defp load_avg_file(idx) do
    case File.read("/proc/loadavg") do
      {:ok, data} ->
        case Float.parse(Enum.at(String.split(data), idx, "")) do
          {v, _} -> Float.round(v, 2)
          _ -> nil
        end

      _ ->
        nil
    end
  end

  # cpu_sup returns load averages multiplied by 256.
  defp load_avg(v) when is_number(v), do: Float.round(v / 256.0, 2)
  defp load_avg(_), do: nil

  defp to_float(v) when is_float(v), do: Float.round(v, 1)
  defp to_float(v) when is_integer(v), do: Float.round(v * 1.0, 1)
  defp to_float(_), do: nil

  defp short_erts do
    ver = to_string(:erlang.system_info(:system_version))

    case Regex.run(~r/\[(erts-[^\]]+)\]/, ver, capture: :all_but_first) do
      [m] -> m
      _ -> ver
    end
  end

  defp hostname do
    case :inet.gethostname() do
      {:ok, name} -> List.to_string(name)
      _ -> "unknown"
    end
  end

  defp os_type do
    case :os.type() do
      {:unix, os} -> Atom.to_string(os)
      {family, os} -> "#{family}/#{os}"
    end
  end
end
