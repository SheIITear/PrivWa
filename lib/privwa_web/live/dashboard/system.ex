defmodule PrivWaWeb.Dashboard.System do
  @moduledoc "System page: host and Elixir runtime numbers for debugging the server itself."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  def panel(assigns) do
    ~H"""
    <div class="grid lg:grid-cols-2 gap-x-12 gap-y-8 max-w-5xl">
      <section>
        <h2 class="text-sm font-semibold mb-2">Load</h2>
        <dl class="pw-divide">
          <.kv label="CPU" value={if @sys.cpu_util, do: "#{@sys.cpu_util}%", else: "n/a"} />
          <.kv
            label="Load average, 1 / 5 / 15 min"
            value={"#{fmt_num(@sys.load1)} / #{fmt_num(@sys.load5)} / #{fmt_num(@sys.load15)}"}
          />
          <.kv
            label="Host memory used"
            value={
              if pct = host_used_pct(@sys),
                do: "#{pct}% of #{mb(@sys.os_mem_total)} MB",
                else: "n/a"
            }
          />
          <.kv label="Uptime" value={fmt_uptime(@summary.uptime_ms)} />
        </dl>
      </section>

      <section>
        <h2 class="text-sm font-semibold mb-2">Protocol</h2>
        <dl class="pw-divide">
          <.kv label="Stanzas" value={"#{@summary.msg_total} (#{@summary.msg_per_sec} per second)"} />
          <.kv label="Received" value={"#{mb(@summary.rx_total)} MB"} />
          <.kv label="Sent" value={"#{mb(@summary.tx_total)} MB"} />
          <.kv
            label="Codec time, median / slowest 5%"
            value={"#{@summary.codec_p50_us} / #{@summary.codec_p95_us} µs"}
          />
          <.kv label="Codec errors" value={@summary.codec_errors} />
        </dl>
      </section>

      <section>
        <h2 class="text-sm font-semibold mb-2">Server process</h2>
        <dl class="pw-divide">
          <.kv label="Host" value={"#{@sys.hostname} (#{@sys.os_type})"} mono />
          <.kv label="OS PID" value={@sys.os_pid} mono />
          <.kv label="Elixir / OTP" value={"#{@sys.elixir} / #{@sys.otp}"} mono />
          <.kv label="ERTS" value={@sys.erts} mono />
          <.kv label="Schedulers" value={@sys.schedulers} />
          <.kv label="BEAM processes" value={@sys.process_count} />
          <.kv label="Run queue" value={@sys.run_queue} />
        </dl>
      </section>

      <section>
        <h2 class="text-sm font-semibold mb-2">BEAM memory</h2>
        <dl class="pw-divide">
          <.kv label="Total" value={"#{mb(@sys.mem_total)} MB"} />
          <.kv label="Processes" value={"#{mb(@sys.mem_processes)} MB"} />
          <.kv label="Binaries" value={"#{mb(@sys.mem_binary)} MB"} />
          <.kv label="ETS tables" value={"#{mb(@sys.mem_ets)} MB"} />
        </dl>
      </section>

      <section class="lg:col-span-2">
        <h2 class="text-sm font-semibold mb-2">Largest BEAM processes</h2>
        <dl class="pw-divide">
          <div
            :for={p <- @sys.top_procs}
            class="flex items-baseline justify-between gap-4 py-2 text-sm"
          >
            <dt class="pw-font-mono text-xs break-all">{p.name}</dt>
            <dd class="shrink-0 tabular-nums">{mb(p.memory)} MB</dd>
          </div>
        </dl>
      </section>
    </div>
    """
  end
end
