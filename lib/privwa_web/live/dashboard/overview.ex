defmodule PrivWaWeb.Dashboard.Overview do
  @moduledoc "Overview page: public endpoint, things that need an operator, traffic and who is online."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  @online_limit 6
  @busy_pct 90

  def panel(assigns) do
    online = online_accounts(assigns.connected, assigns.accounts)

    assigns =
      assign(assigns,
        online: Enum.take(online, @online_limit),
        online_count: length(online),
        codes_needed:
          Enum.filter(assigns.pairings, &(pairing_step(&1, assigns.accounts) == :enter_code)),
        log_errors: Enum.count(assigns.logs, &(&1.level == :error)),
        warnings: resource_warnings(assigns.sys)
      )

    ~H"""
    <div class="space-y-6">
      <section :if={@public_host} class="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div class="min-w-0">
          <h2 class="text-sm pw-muted-text">Public endpoint</h2>
          <div class="pw-font-mono text-lg sm:text-2xl mt-1 break-all">{@public_host}</div>
        </div>
        <.copy_button value={@public_host} label="Copy public endpoint" class="pw-btn-primary" />
      </section>
      <section :if={!@public_host} class="pw-warning rounded-xl px-5 py-4 flex gap-3.5">
        <span class="size-5 shrink-0 mt-0.5 pw-warn-text"><.nav_icon name="alert" /></span>
        <div>
          <h2 class="text-base font-semibold">Phones cannot connect from outside</h2>
          <p class="text-sm pw-muted-text mt-1">
            There is no public endpoint. Start the tunnel or set <code class="pw-font-mono text-xs">WA_PUBLIC_HOST</code>.
          </p>
        </div>
      </section>

      <div class="grid lg:grid-cols-[minmax(0,1fr)_300px] xl:grid-cols-[minmax(0,1fr)_380px] gap-6 items-start">
        <div class="max-lg:order-2 min-w-0">
          <.traffic_chart history={@history} summary={@summary} />
        </div>

        <div class="lg:space-y-6 min-w-0 max-lg:contents">
          <section
            :if={@codes_needed != [] or @mobile_regs != [] or @log_errors > 0 or @warnings != []}
            class="pw-panel rounded-xl max-lg:order-1"
          >
            <h2 class="text-sm font-semibold px-5 pt-4 pb-2">Needs attention</h2>
            <ul class="pw-divide text-sm">
              <li :for={p <- @codes_needed} class="pw-attention-row">
                <span>
                  <span class="block font-medium">+{p.phone}</span>
                  <span class="block text-xs pw-muted-text mt-0.5">Linking {p.platform || "a device"}</span>
                </span>
                <.link patch={~p"/?tab=pairings"} class="pw-btn-ghost pw-btn-sm">Enter code</.link>
              </li>
              <li :for={r <- @mobile_regs} class="pw-attention-row">
                <span>
                  <span class="block font-medium">+{r.phone}</span>
                  <span class="block text-xs pw-muted-text mt-0.5">
                    Registering with code <span class="pw-font-mono text-sm pw-text">{r.code}</span>
                  </span>
                </span>
                <.copy_button value={r.code} label={"Copy code for +#{r.phone}"} />
              </li>
              <li :for={warning <- @warnings} class="pw-attention-row">
                <span>{warning}</span>
                <.link patch={~p"/?tab=system"} class="pw-btn-ghost pw-btn-sm">Open System</.link>
              </li>
              <li :if={@log_errors > 0} class="pw-attention-row">
                <span>
                  {@log_errors} {if @log_errors == 1, do: "error", else: "errors"} in the console
                </span>
                <.link patch={~p"/?tab=console&level=error"} class="pw-btn-ghost pw-btn-sm">Show</.link>
              </li>
            </ul>
          </section>

          <section class="pw-panel rounded-xl overflow-hidden max-lg:order-3">
            <h2 class="text-sm font-semibold px-5 pt-4 pb-2">
              Online accounts
              <span class="font-normal pw-muted-text tabular-nums ml-1">{@online_count}</span>
            </h2>
            <p :if={@online == []} class="px-5 pb-5 text-sm pw-muted-text">
              No accounts are online.
            </p>
            <ul :if={@online != []} class="pw-divide">
              <li :for={d <- @online}>
                <.link
                  patch={~p"/?#{[tab: "accounts", account: d.account]}"}
                  class="pw-row flex items-center justify-between gap-3 px-5 py-2.5 text-sm"
                >
                  <span class="truncate tabular-nums">{d.title}</span>
                  <span class="flex items-center gap-2 min-w-0 pw-muted-text">
                    <span class="truncate">{d.devices}</span>
                    <span class="size-3.5 shrink-0"><.nav_icon name="chevron" /></span>
                  </span>
                </.link>
              </li>
            </ul>
            <.link
              :if={@online_count > length(@online)}
              patch={~p"/?tab=accounts&status=online"}
              class="pw-row block px-5 py-3 text-sm pw-muted-text border-t pw-border"
            >
              Show all {@online_count}
            </.link>
          </section>
        </div>
      </div>
    </div>
    """
  end

  # Two lines on one KB/s axis. The hover readout lives in the TrafficChart hook
  # (assets/js/app.js); everything else is plain SVG from the server.
  defp traffic_chart(assigns) do
    peak = assigns.history |> Enum.flat_map(&Tuple.to_list/1) |> Enum.max(fn -> 0.0 end)
    top = nice_ceiling(peak)

    assigns =
      assign(assigns,
        top: top,
        rx: points(assigns.history, 0, top),
        tx: points(assigns.history, 1, top),
        json: JSON.encode!(Enum.map(assigns.history, &Tuple.to_list/1))
      )

    ~H"""
    <section class="pw-panel rounded-xl p-5">
      <h2 class="text-sm font-semibold">Traffic, last 5 minutes</h2>
      <dl class="flex gap-10 mt-4 tabular-nums">
        <div :for={
          {label, rate, key} <- [
            {"Received", @summary.rx_kbps, "pw-key-rx"},
            {"Sent", @summary.tx_kbps, "pw-key-tx"}
          ]
        }>
          <dt class="flex items-center gap-2 text-sm pw-muted-text">
            <span class={["pw-key", key]}></span>{label}
          </dt>
          <dd class="text-2xl sm:text-3xl font-semibold mt-1">{fmt_rate(rate)}</dd>
        </div>
      </dl>

      <%= if length(@history) < 2 do %>
        <div class="h-64 xl:h-80 mt-6 grid place-items-center text-sm pw-muted-text">
          The chart starts after 10 seconds.
        </div>
      <% else %>
        <div
          id="traffic-chart"
          phx-hook="TrafficChart"
          data-points={@json}
          class="relative h-64 xl:h-80 mt-6"
          role="img"
          aria-label={"Traffic over the last 5 minutes. Now receiving #{fmt_rate(@summary.rx_kbps)} and sending #{fmt_rate(@summary.tx_kbps)}."}
        >
          <div class="absolute inset-x-0 top-0 border-t pw-border"></div>
          <div class="absolute inset-x-0 top-1/2 border-t pw-border"></div>
          <div class="absolute inset-x-0 bottom-0 border-t pw-border-strong"></div>
          <span class="absolute left-0 top-1 text-xs pw-dim-text">{axis_label(@top)}</span>
          <svg
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
            class="absolute inset-0 w-full h-full overflow-visible"
          >
            <polyline points={@rx} class="pw-line pw-line-rx" />
            <polyline points={@tx} class="pw-line pw-line-tx" />
          </svg>
          <div id="traffic-chart-hover" phx-update="ignore">
            <div data-cursor hidden class="absolute inset-y-0 w-px pw-cursor"></div>
            <div data-readout hidden class="absolute top-2 pw-readout text-xs tabular-nums"></div>
          </div>
        </div>
        <div class="flex justify-between text-xs pw-dim-text mt-2">
          <span>5 min ago</span><span>Now</span>
        </div>
      <% end %>
    </section>
    """
  end

  # 60 slots across the chart; the newest sample is always at the right edge.
  defp points(history, series, top) do
    offset = 60 - length(history)

    history
    |> Enum.with_index(offset)
    |> Enum.map_join(" ", fn {sample, i} ->
      x = Float.round(i / 59 * 100, 2)
      y = Float.round(100 - elem(sample, series) / top * 100, 2)
      "#{x},#{y}"
    end)
  end

  # Rounds up to 1, 2 or 5 times a power of ten, so the axis label is a round number.
  defp nice_ceiling(peak) when peak <= 1, do: 1.0

  defp nice_ceiling(peak) do
    base = :math.pow(10, floor(:math.log10(peak)))
    Enum.find([1, 2, 5, 10], &(&1 * base >= peak)) * base
  end

  # One row per account, plus one for any connection that has no account here.
  defp online_accounts(connected, accounts) do
    connected = MapSet.new(connected)

    rows =
      for a <- accounts,
          online = Enum.filter(a.devices, &(&1["jid"] in connected)),
          online != [] do
        %{title: "+" <> a.phone, devices: describe(online), account: a.lid_user}
      end

    known = for a <- accounts, d <- a.devices, into: MapSet.new(), do: d["jid"]

    unknown =
      for jid <- MapSet.difference(connected, known) do
        %{title: jid, devices: "No account", account: nil}
      end

    rows ++ Enum.sort_by(unknown, & &1.title)
  end

  defp describe([device]), do: device_name(device)
  defp describe(devices), do: "#{length(devices)} devices"

  defp axis_label(kb) when kb >= 1024, do: fmt_rate(kb)
  defp axis_label(kb), do: "#{round(kb)} KB/s"

  defp resource_warnings(sys) do
    [{"CPU", sys.cpu_util}, {"Host memory", host_used_pct(sys)}]
    |> Enum.filter(fn {_, pct} -> is_number(pct) and pct >= @busy_pct end)
    |> Enum.map(fn {name, pct} -> "#{name} is at #{round(pct)}%" end)
  end
end
