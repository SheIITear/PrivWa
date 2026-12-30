defmodule PrivWaWeb.DashboardLive do
  @moduledoc """
  Admin console: server overview, account/device management (delete accounts,
  remove devices, kick sessions, clear queues), groups, pending pairing approvals
  and mobile OTP codes, media blobs and the live decoded traffic feed.
  """

  use PrivWaWeb, :live_view
  require Logger

  @traffic_limit 40
  @whitespace_regex Regex.import(~r/\s+/E)

  @nav [
    {"overview", "Overview"},
    {"accounts", "Accounts"},
    {"groups", "Groups"},
    {"pairings", "Pairing & OTP"},
    {"media", "Media"},
    {"traffic", "Live traffic"},
    {"console", "Console"},
    {"apk", "APK Patcher"},
    {"tools", "Tools"}
  ]

  ## ── Lifecycle ────────────────────────────────────────────────────────

  def mount(params, session, socket) do
    tab = normalize_tab(params["tab"])

    if session["wa_auth"] != true do
      {:ok, assign(socket, :unauthorized, true)}
    else
      {:ok, init_socket(socket, tab)}
    end
  end

  def handle_params(params, _uri, socket) do
    tab = normalize_tab(params["tab"])

    if socket.assigns[:tab] == tab do
      {:noreply, socket}
    else
      {:noreply, socket |> assign(:tab, tab) |> refresh_lists() |> refresh_sys()}
    end
  end

  defp normalize_tab(t) when is_binary(t) do
    if Enum.any?(@nav, fn {id, _} -> id == t end), do: t, else: "overview"
  end

  defp normalize_tab(_), do: "overview"

  defp init_socket(socket, tab) do
    if connected?(socket) do
      WA.Core.Telemetry.subscribe()
      WA.Core.LogRing.subscribe()
      Process.send_after(self(), :tick, 1000)
    end

    logs = WA.Core.LogRing.recent(200) |> Enum.reverse()

    traffic =
      WA.Core.Telemetry.recent(@traffic_limit) |> Enum.reverse() |> Enum.map(&traffic_item/1)

    groups = list_groups()
    accounts = WA.Core.Accounts.list_accounts()
    media_blobs = WA.Features.Media.list()

    socket
    |> assign(:page_title, "PrivWa")
    |> assign(:nav, @nav)
    |> assign(:traffic_limit, @traffic_limit)
    |> assign(:tab, tab)
    |> assign(:summary, displayed_summary(WA.Core.Telemetry.summary()))
    |> assign(:connected, WA.Core.Telemetry.connected_jids())
    |> assign(:pairings, WA.Features.Pairing.list_pending())
    |> assign(:accounts, accounts)
    |> assign(:groups, groups)
    |> assign(:visible_groups, groups)
    |> assign(:visible_accounts, accounts)
    |> assign(:mobile_regs, WA.Features.MobileRegistration.list_pending())
    |> assign(:group_query, "")
    |> assign(:account_query, "")
    |> assign(:media_blobs, media_blobs)
    |> assign(:media_count, WA.Features.Media.count())
    |> assign(:media_query, "")
    |> assign(:visible_media, filter_media(media_blobs, ""))
    |> assign(:tunnel_host, tunnel_host())
    |> assign(:public_host, public_host())
    |> assign(:reg_base_url, registration_base_url())
    |> assign(:sys, WA.Core.SysInfo.snapshot())
    |> assign(:noise_ca, WA.Core.Crypto.root_public_hex())
    |> assign(:reg_pub, WA.Core.Crypto.registration_public_hex())
    |> assign(:webhook_url, WA.Features.Webhook.url())
    |> assign(:approve_code, %{})
    |> assign(:toast, nil)
    |> assign(:confirm, nil)
    |> assign(:traffic_paused, false)
    |> assign(:last_sys_refresh, System.monotonic_time(:millisecond))
    |> assign(:last_lists_refresh, System.monotonic_time(:millisecond))
    |> assign(:logs, logs)
    |> assign(:log_query, "")
    |> assign(:log_level, "all")
    |> assign(:log_paused, false)
    |> assign(:visible_logs, filter_logs(logs, "", "all"))
    |> stream(:traffic, traffic)
    |> assign(:traffic_empty, traffic == [])
  end

  defp list_groups, do: WA.Features.Groups.list_all() |> Enum.sort_by(& &1["creation"])
  defp traffic_item(entry), do: Map.put(entry, :id, entry[:seq])

  defp displayed_summary(summary) do
    Map.take(summary, [
      :active_connections,
      :rx_total,
      :tx_total,
      :msg_total,
      :msg_per_sec,
      :codec_p50_us,
      :codec_p95_us,
      :rx_kbps,
      :tx_kbps,
      :uptime_ms
    ])
  end

  defp public_host do
    case Application.get_env(:privwa, :tunnel_host) || Application.get_env(:privwa, :public_host) do
      h when is_binary(h) and h != "" -> h
      _ -> nil
    end
  end

  defp tunnel_host, do: public_host() || "direct (no tunnel)"

  defp registration_base_url do
    case System.get_env("WA_REGISTRATION_BASE_URL") do
      url when is_binary(url) and url != "" ->
        url

      _ ->
        case public_host() do
          nil ->
            "http://127.0.0.1:" <>
              Integer.to_string(Application.get_env(:privwa, :http_port, 4000)) <> "/v2"

          host_port ->
            (System.get_env("WA_REGISTRATION_SCHEME") || "http") <> "://" <> host_port <> "/v2"
        end
    end
  end

  ## ── Render ───────────────────────────────────────────────────────────

  def render(%{unauthorized: true} = assigns) do
    ~H"""
    <div class="min-h-screen pw-shell pw-text flex items-center justify-center p-6">
      <div class="pw-panel rounded-2xl p-8 max-w-md w-full text-center">
        <div class="text-5xl font-semibold pw-accent-text leading-none">401</div>
        <h1 class="text-base font-semibold mt-3 mb-2">Password required</h1>
        <p class="text-xs pw-muted-text leading-relaxed">
          Authenticate with HTTP Basic auth using the panel password configured on this server.
        </p>
      </div>
    </div>
    """
  end

  def render(assigns) do
    ~H"""
    <div class="min-h-screen pw-shell pw-text antialiased flex flex-col lg:flex-row">
      <%!-- ── Sidebar ─────────────────────────────────────────────── --%>
      <aside class="lg:w-[264px] shrink-0 border-b lg:border-b-0 lg:border-r pw-sidebar lg:sticky lg:top-0 lg:h-screen flex flex-col z-30">
        <a href={~p"/"} class="px-5 pt-6 pb-4 flex items-center group">
          <span class="text-[22px] font-semibold leading-none tracking-tight">PrivWa</span>
        </a>

        <nav class="px-3 pb-3 flex lg:flex-col gap-1 overflow-x-auto">
          <%= for {id, label} <- @nav do %>
            <a
              href={~p"/?tab=#{id}"}
              phx-click={JS.push("switch_tab", value: %{tab: id})}
              class={nav_class(@tab == id)}
            >
              <span class="size-[17px] shrink-0 opacity-90"><.nav_icon name={id} /></span>
              <span class="whitespace-nowrap">{label}</span>
              <%= if (n = badge_count(assigns, id)) do %>
                <span class="ml-auto pw-badge">{n}</span>
              <% end %>
            </a>
          <% end %>
        </nav>

        <div class="mt-auto hidden lg:block p-4 space-y-3">
          <div class="pw-panel pw-panel-deep rounded-xl p-3.5 space-y-2.5">
            <div class="flex items-center justify-between">
              <span class="text-xs pw-muted-text">Public endpoint</span>
              <span class="size-1.5 rounded-full bg-emerald-400 pw-live-dot"></span>
            </div>
            <div class="pw-font-mono text-xs pw-accent-text break-all leading-relaxed">
              {@tunnel_host}
            </div>
            <button type="button" data-copy={@tunnel_host} class="pw-btn-ghost pw-btn-sm w-full">
              <span data-copy-label>Copy endpoint</span>
            </button>
          </div>
          <div class="px-1 flex items-center justify-between text-[11px] pw-dim-text">
            <span>Noise CA root</span>
            <span class="pw-muted-text" title={@noise_ca}>{String.slice(@noise_ca, 0, 12)}…</span>
          </div>
        </div>
      </aside>

      <%!-- ── Main column ────────────────────────────────────────── --%>
      <div class="flex-1 min-w-0 flex flex-col">
        <header class="sticky top-0 z-20 pw-header border-b px-5 sm:px-7 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div class="flex items-center gap-3">
              <h1 class="text-lg font-semibold tracking-tight">{tab_title(@tab)}</h1>
              <span class="pw-live-pill"><span class="size-1.5 rounded-full bg-emerald-400 pw-live-dot"></span>
              live</span>
            </div>
            <p class="text-xs pw-muted-text mt-0.5">{tab_subtitle(@tab)}</p>
          </div>

          <div class="flex flex-wrap items-center gap-3">
            <div class="hidden xl:flex items-center gap-2.5 text-xs pw-muted-text mr-1">
              <span class="px-2.5 py-1.5 rounded-lg pw-panel-deep">
                <span class="pw-text font-semibold">{@summary.active_connections}</span> online
              </span>
              <span class="px-2.5 py-1.5 rounded-lg pw-panel-deep">
                <span class="pw-text font-semibold">{length(@accounts)}</span> accounts
              </span>
            </div>

            <div class="pw-theme-switch" role="group" aria-label="Color theme">
              <button type="button" class="pw-theme-btn" data-pw-set="rose" title="Rose">
                <span class="pw-swatch pw-swatch-rose"></span><span>Rose</span>
              </button>
              <button type="button" class="pw-theme-btn" data-pw-set="azure" title="Azure">
                <span class="pw-swatch pw-swatch-azure"></span><span>Azure</span>
              </button>
              <button type="button" class="pw-theme-btn" data-pw-set="crimson" title="Crimson">
                <span class="pw-swatch pw-swatch-crimson"></span><span>Crimson</span>
              </button>
            </div>
          </div>
        </header>

        <main class="flex-1 p-5 sm:p-7">
          <div id={"pw-panel-#{@tab}"} class="max-w-[1480px] mx-auto pw-fade-in">
            <%= case @tab do %>
              <% "overview" -> %>
                <.overview_panel {assigns} />
              <% "accounts" -> %>
                <.accounts_panel {assigns} />
              <% "groups" -> %>
                <.groups_panel {assigns} />
              <% "pairings" -> %>
                <.pairings_panel {assigns} />
              <% "media" -> %>
                <.media_panel {assigns} />
              <% "traffic" -> %>
                <.traffic_panel {assigns} />
              <% "console" -> %>
                <.console_panel {assigns} />
              <% "apk" -> %>
                <.apk_panel {assigns} />
              <% _ -> %>
                <.tools_panel {assigns} />
            <% end %>
          </div>
        </main>
      </div>

      <%!-- Floating toast (bottom-right, no layout shift) --%>
      <%= if @toast do %>
        <div class="fixed bottom-6 right-6 z-50 max-w-md w-[calc(100vw-3rem)] sm:w-auto">
          <div class={toast_class(@toast.kind)} role="status">
            <span class={[
              "size-2 rounded-full shrink-0",
              if(@toast.kind == :error, do: "bg-rose-400", else: "bg-emerald-400")
            ]}></span>
            <span class="flex-1 leading-relaxed">{@toast.text}</span>
            <button
              phx-click="dismiss_toast"
              class="opacity-60 hover:opacity-100 text-lg leading-none cursor-pointer ml-2"
            >&times;</button>
          </div>
        </div>
      <% end %>

      <%!-- Confirmation modal --%>
      <%= if @confirm do %>
        <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-md p-4">
          <div class="pw-modal rounded-2xl max-w-md w-full p-6">
            <div class="flex items-center gap-3 mb-3">
              <div class="size-9 rounded-xl bg-rose-500/10 border border-rose-500/25 flex items-center justify-center text-rose-400">
                <span class="size-4"><.nav_icon name="alert" /></span>
              </div>
              <h3 class="text-xl font-semibold leading-tight">{@confirm.title}</h3>
            </div>
            <p class="text-sm pw-muted-text mb-6 leading-relaxed">{@confirm.message}</p>
            <div class="flex justify-end gap-3">
              <button phx-click="cancel_confirm" class="pw-btn-ghost px-4 py-2 text-sm">Cancel</button>
              <button phx-click="confirm_action" class="pw-btn-solid-danger">{@confirm.label ||
                "Delete"}</button>
            </div>
          </div>
        </div>
      <% end %>
    </div>
    """
  end

  ## ── Panels ───────────────────────────────────────────────────────────

  defp overview_panel(assigns) do
    assigns =
      assign(
        assigns,
        :max_proc_mem,
        Enum.reduce(assigns.sys.top_procs, 1, fn p, acc -> max(acc, p.memory) end)
      )

    ~H"""
    <div class="space-y-6">
      <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <.stat
          icon="pulse"
          label="Active connections"
          value={@summary.active_connections}
          accent="pw-accent-text"
          sub="established Noise sessions"
        />
        <.stat
          icon="download"
          label="Down speed"
          value={"#{@summary.rx_kbps} KB/s"}
          sub="incoming traffic"
        />
        <.stat
          icon="upload"
          label="Up speed"
          value={"#{@summary.tx_kbps} KB/s"}
          sub="outgoing traffic"
        />
        <.stat
          icon="clock"
          label="Uptime"
          value={fmt_uptime(@summary.uptime_ms)}
          sub={"#{@summary.msg_total} stanzas, #{@summary.msg_per_sec} per second"}
        />
      </div>

      <%!-- Server resources --%>
      <div class="grid lg:grid-cols-3 gap-5">
        <div class="pw-panel rounded-2xl p-5">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-semibold">Server process</h2>
          </div>
          <dl class="pw-divide text-xs">
            <.kv label="OS PID" value={@sys.os_pid} mono />
            <.kv label="Host" value={"#{@sys.hostname} (#{@sys.os_type})"} mono />
            <.kv label="Elixir / OTP" value={"#{@sys.elixir} / OTP #{@sys.otp}"} mono />
            <.kv label="ERTS" value={@sys.erts} mono />
            <.kv label="Schedulers" value={to_string(@sys.schedulers)} />
            <.kv label="BEAM processes" value={to_string(@sys.process_count)} />
            <.kv label="Run queue" value={to_string(@sys.run_queue)} />
          </dl>
        </div>

        <div class="pw-panel rounded-2xl p-5">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-sm font-semibold">CPU</h2>
            <span class="text-[11px] pw-dim-text">host utilisation</span>
          </div>
          <div class="flex items-end justify-between mb-3">
            <div class="pw-stat-value text-3xl pw-accent-text">
              {if @sys.cpu_util, do: "#{@sys.cpu_util}%", else: "n/a"}
            </div>
            <div class="text-[11px] pw-muted-text">load 1m {fmt_num(@sys.load1)}</div>
          </div>
          <div class="pw-bar mb-4">
            <div class="pw-bar-fill" style={"width: #{bar_pct(@sys.cpu_util)}%"}></div>
          </div>
          <dl class="pw-divide text-xs">
            <.kv label="Load avg 1m" value={fmt_num(@sys.load1)} />
            <.kv label="Load avg 5m" value={fmt_num(@sys.load5)} />
            <.kv label="Load avg 15m" value={fmt_num(@sys.load15)} />
            <.kv label="Schedulers online" value={to_string(@sys.schedulers)} />
          </dl>
        </div>

        <div class="pw-panel rounded-2xl p-5">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-sm font-semibold">Memory</h2>
            <span class="text-[11px] pw-dim-text">BEAM total</span>
          </div>
          <div class="flex items-end justify-between mb-3">
            <div class="pw-stat-value text-3xl">
              {mb(@sys.mem_total)} <span class="text-sm font-normal pw-dim-text">MB</span>
            </div>
            <div class="text-[11px] pw-muted-text">{host_mem_label(@sys)}</div>
          </div>
          <div class="pw-bar mb-4">
            <div class="pw-bar-fill" style={"width: #{bar_pct(host_used_pct(@sys))}%"}></div>
          </div>
          <dl class="pw-divide text-xs">
            <.kv label="BEAM processes" value={"#{mb(@sys.mem_processes)} MB"} />
            <.kv label="BEAM binary" value={"#{mb(@sys.mem_binary)} MB"} />
            <.kv label="BEAM ETS" value={"#{mb(@sys.mem_ets)} MB"} />
            <.kv label="Host RAM" value={"#{mb(@sys.os_mem_total)} MB"} />
          </dl>
        </div>
      </div>

      <%!-- Client endpoint / domain --%>
      <div class="pw-panel rounded-2xl p-5 sm:p-6 relative overflow-hidden">
        <div class="absolute inset-x-0 top-0 h-[2px] pw-accent-bar opacity-80"></div>
        <div class="flex flex-wrap items-center justify-between gap-2 mb-5">
          <h2 class="text-sm font-semibold">Point clients to this server</h2>
        </div>

        <div class="grid md:grid-cols-2 gap-4 text-xs">
          <div class="pw-panel-deep rounded-xl p-4">
            <div class="pw-muted-text mb-2">Server domain (host:port)</div>
            <div class="flex items-center justify-between gap-3">
              <code class="pw-accent-text pw-font-mono text-sm break-all">{@tunnel_host}</code>
              <button type="button" data-copy={@tunnel_host} class="pw-btn-ghost pw-btn-sm shrink-0"><span data-copy-label>Copy</span></button>
            </div>
          </div>
          <div class="pw-panel-deep rounded-xl p-4">
            <div class="pw-muted-text mb-2">Registration API base URL</div>
            <div class="flex items-center justify-between gap-3">
              <code class="pw-text pw-font-mono text-xs break-all">{@reg_base_url}</code>
              <button type="button" data-copy={@reg_base_url} class="pw-btn-ghost pw-btn-sm shrink-0"><span data-copy-label>Copy</span></button>
            </div>
          </div>
          <div class="pw-panel-deep rounded-xl p-4">
            <div class="pw-muted-text mb-2">Noise CA root (public)</div>
            <div class="flex items-center justify-between gap-3">
              <code class="pw-muted-text pw-font-mono text-[11px] break-all">{@noise_ca}</code>
              <button type="button" data-copy={@noise_ca} class="pw-btn-ghost pw-btn-sm shrink-0"><span data-copy-label>Copy</span></button>
            </div>
          </div>
          <div class="pw-panel-deep rounded-xl p-4">
            <div class="pw-muted-text mb-2">Registration public key</div>
            <div class="flex items-center justify-between gap-3">
              <code class="pw-muted-text pw-font-mono text-[11px] break-all">{@reg_pub}</code>
              <button type="button" data-copy={@reg_pub} class="pw-btn-ghost pw-btn-sm shrink-0"><span data-copy-label>Copy</span></button>
            </div>
          </div>
        </div>
        <p class="text-[11px] pw-dim-text mt-4">
          Point the client app to this domain. Registration and media traffic are served through it.
        </p>
      </div>

      <%!-- Traffic stats + online accounts --%>
      <div class="grid lg:grid-cols-3 gap-5">
        <div class="lg:col-span-2 pw-panel rounded-2xl p-5 sm:p-6">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-sm font-semibold">Online accounts</h2>
            <a
              href={~p"/?tab=accounts"}
              phx-click={JS.push("switch_tab", value: %{tab: "accounts"})}
              class="text-xs pw-accent-text hover:opacity-80 transition"
            >Manage accounts</a>
          </div>
          <%= if @connected == [] do %>
            <div class="py-6 text-center rounded-xl pw-panel-deep text-xs pw-dim-text">
              No devices currently connected.
            </div>
          <% else %>
            <div class="flex flex-wrap gap-2">
              <%= for jid <- Enum.take(@connected, 24) do %>
                <span class="pw-chip"><span class="size-1.5 rounded-full bg-emerald-400"></span><span class="pw-font-mono text-[11px]">{jid}</span></span>
              <% end %>
            </div>
          <% end %>

          <div class="mt-5 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <.mini label="Traffic Rx" value={"#{mb(@summary.rx_total)} MB"} />
            <.mini label="Traffic Tx" value={"#{mb(@summary.tx_total)} MB"} />
            <.mini
              label="Codec p50 / p95"
              value={"#{@summary.codec_p50_us} / #{@summary.codec_p95_us} µs"}
            />
            <.mini label="Stanzas" value={"#{@summary.msg_total} (#{@summary.msg_per_sec}/s)"} />
          </div>
        </div>

        <div class="pw-panel rounded-2xl p-5 sm:p-6">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-sm font-semibold">Top BEAM processes</h2>
            <span class="text-xs pw-dim-text">Memory</span>
          </div>
          <div class="space-y-3 text-xs">
            <%= for p <- @sys.top_procs do %>
              <div>
                <div class="flex items-center justify-between gap-3 mb-1">
                  <span class="pw-font-mono pw-muted-text truncate">{p.name}</span>
                  <span class="pw-font-mono text-[11px] pw-text shrink-0 tabular-nums">{mb(p.memory)} MB</span>
                </div>
                <div class="pw-bar" style="height:3px">
                  <div
                    class="pw-bar-fill opacity-70"
                    style={"width: #{max(3, round(p.memory / @max_proc_mem * 100))}%"}
                  >
                  </div>
                </div>
              </div>
            <% end %>
          </div>
        </div>
      </div>

      <div class="grid sm:grid-cols-3 gap-4">
        <a
          href={~p"/?tab=pairings"}
          phx-click={JS.push("switch_tab", value: %{tab: "pairings"})}
          class="pw-panel pw-panel-hover rounded-2xl p-5 block group"
        >
          <div class="flex items-center justify-between">
            <span class="pw-stat-value">{length(@pairings)}</span>
            <span class="pw-badge">Pairings</span>
          </div>
          <div class="text-xs pw-muted-text mt-2">Pending pairing approvals</div>
        </a>
        <a
          href={~p"/?tab=pairings"}
          phx-click={JS.push("switch_tab", value: %{tab: "pairings"})}
          class="pw-panel pw-panel-hover rounded-2xl p-5 block group"
        >
          <div class="flex items-center justify-between">
            <span class="pw-stat-value pw-accent-2-text">{length(@mobile_regs)}</span>
            <span class="pw-badge">OTP codes</span>
          </div>
          <div class="text-xs pw-muted-text mt-2">Mobile OTP codes in flight</div>
        </a>
        <a
          href={~p"/?tab=groups"}
          phx-click={JS.push("switch_tab", value: %{tab: "groups"})}
          class="pw-panel pw-panel-hover rounded-2xl p-5 block group"
        >
          <div class="flex items-center justify-between">
            <span class="pw-stat-value">{length(@groups)}
            <span class="pw-dim-text">/</span> {@media_count}</span>
            <span class="pw-badge">Storage</span>
          </div>
          <div class="text-xs pw-muted-text mt-2">Groups and media blobs</div>
        </a>
      </div>
    </div>
    """
  end

  defp accounts_panel(assigns) do
    ~H"""
    <div class="space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <form
          id="account-search"
          phx-change="search_accounts"
          class="flex-1 min-w-[240px] max-w-xl relative"
        >
          <span class="absolute left-3.5 top-1/2 -translate-y-1/2 size-4 pw-dim-text pointer-events-none"><.nav_icon name="search" /></span>
          <input
            type="search"
            name="q"
            value={@account_query}
            phx-debounce="150"
            placeholder="Search by phone, JID, LID, platform…"
            class="w-full pw-input pl-10 pr-4 py-2.5 text-sm"
          />
        </form>
        <%= if @accounts != [] do %>
          <button phx-click="ask_delete_all_accounts" class="pw-btn-danger px-3.5 py-2.5">
            Delete all ({length(@accounts)})
          </button>
        <% end %>
      </div>

      <%= if @visible_accounts == [] do %>
        <div class="pw-panel border-dashed rounded-2xl p-14 text-center">
          <div class="text-sm pw-muted-text">
            {if @accounts == [],
              do: "No accounts registered yet.",
              else: "No accounts match your search."}
          </div>
          <div class="text-xs pw-dim-text mt-1.5">
            Registered mobile numbers and linked companions appear here.
          </div>
        </div>
      <% end %>

      <div class="space-y-3">
        <%= for a <- @visible_accounts do %>
          <% devices = List.wrap(a.devices) |> Enum.sort_by(& &1["index"]) %>
          <% companions = Enum.reject(devices, fn d -> d["index"] == 0 end) %>
          <% primary = Enum.find(devices, fn d -> d["index"] == 0 end) %>
          <% online_count = Enum.count(devices, fn d -> d["jid"] in @connected end) %>
          <div class="pw-panel rounded-2xl overflow-hidden">
            <div class="px-5 py-4 flex flex-wrap items-center justify-between gap-3">
              <div class="flex items-center gap-3.5">
                <span class={[
                  "size-2.5 rounded-full",
                  if(online_count > 0,
                    do: "bg-emerald-400 shadow-[0_0_10px_#34d399]",
                    else: "bg-zinc-600"
                  )
                ]}></span>
                <div>
                  <div class="pw-font-mono text-sm font-medium pw-text">
                    {a.phone}@s.whatsapp.net
                  </div>
                  <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs pw-muted-text mt-1.5">
                    <span class="pw-font-mono">LID {a.lid_user}</span>
                    <span>{length(companions)} companion{if length(companions) != 1, do: "s"}</span>
                    <span>{if primary, do: "Primary present", else: "Simulated only"}</span>
                    <span :if={online_count > 0}>{online_count} online</span>
                  </div>
                </div>
              </div>

              <button
                phx-click="ask_delete_account"
                phx-value-phone={a.phone}
                phx-value-companions={length(companions)}
                class="pw-btn-danger"
              >
                Delete account
              </button>
            </div>

            <%= if devices != [] do %>
              <div class="pw-divide">
                <%= for d <- devices do %>
                  <% jid = d["jid"] %>
                  <% online? = jid in @connected %>
                  <% qsize = WA.Core.Store.queue_size(jid) %>
                  <div class="px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs bg-black/10">
                    <div class="pw-font-mono flex flex-wrap items-center gap-2.5">
                      <%= if d["index"] == 0 do %>
                        <span class="pw-badge">Primary</span>
                      <% else %>
                        <span class="px-1.5 py-0.5 rounded bg-white/[0.05] pw-muted-text text-[10px]">:{d[
                          "index"
                        ]}</span>
                      <% end %>
                      <span class={if(online?, do: "pw-accent-text font-medium", else: "pw-text")}>{jid}</span>
                      <%= if d["lid"] do %>
                        <span class="pw-dim-text">lid {d["lid"]}</span>
                      <% end %>
                      <%= if (d["platform"] || "") != "" do %>
                        <span class="pw-tag">{d["platform"]}</span>
                      <% end %>
                      <%= if online? do %>
                        <span class="text-emerald-400 text-[11px]">Online</span>
                      <% end %>
                      <%= if qsize > 0 do %>
                        <span class="text-amber-300">{qsize} queued</span>
                      <% end %>
                    </div>

                    <div class="flex items-center gap-2">
                      <%= if online? do %>
                        <button
                          phx-click="kick_session"
                          phx-value-jid={jid}
                          class="pw-btn-ghost pw-btn-sm"
                        >
                          Kick session
                        </button>
                      <% end %>
                      <%= if qsize > 0 do %>
                        <button
                          phx-click="clear_queue"
                          phx-value-jid={jid}
                          class="pw-btn-ghost pw-btn-sm text-amber-300"
                        >
                          Clear queue
                        </button>
                      <% end %>
                      <%= if d["index"] != 0 do %>
                        <button
                          phx-click="ask_delete_device"
                          phx-value-jid={jid}
                          class="pw-btn-danger pw-btn-sm"
                        >
                          Remove
                        </button>
                      <% end %>
                    </div>
                  </div>
                <% end %>
              </div>
            <% end %>
          </div>
        <% end %>
      </div>
    </div>
    """
  end

  defp groups_panel(assigns) do
    ~H"""
    <div class="space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <form
          id="group-search"
          phx-change="search_groups"
          class="flex-1 min-w-[240px] max-w-xl relative"
        >
          <span class="absolute left-3.5 top-1/2 -translate-y-1/2 size-4 pw-dim-text pointer-events-none"><.nav_icon name="search" /></span>
          <input
            type="search"
            name="q"
            value={@group_query}
            phx-debounce="150"
            placeholder="Search groups (subject, JID, member, invite code)…"
            class="w-full pw-input pl-10 pr-4 py-2.5 text-sm"
          />
        </form>
        <%= if @groups != [] do %>
          <button phx-click="ask_delete_all_groups" class="pw-btn-danger px-3.5 py-2.5">
            Delete all ({length(@groups)})
          </button>
        <% end %>
      </div>

      <%= if @visible_groups == [] do %>
        <div class="pw-panel border-dashed rounded-2xl p-14 text-center text-sm pw-muted-text">
          {if @groups == [], do: "No groups yet.", else: "No groups match your search."}
        </div>
      <% end %>

      <div class="space-y-2.5">
        <%= for g <- @visible_groups do %>
          <div class="pw-panel rounded-xl overflow-hidden">
            <div class="flex items-start gap-2 pr-4">
              <details class="group flex-1 min-w-0">
                <summary class="cursor-pointer px-5 py-3.5 flex flex-wrap items-center gap-3 text-sm hover:bg-white/[0.02] transition">
                  <span class="size-3.5 pw-dim-text pw-chevron shrink-0"><.nav_icon name="chevron" /></span>
                  <span class="font-medium pw-accent-text">{g["subject"]}</span>
                  <span class="text-xs pw-muted-text">{length(g["participants"] || [])} members</span>
                  <span class="text-xs pw-dim-text pw-font-mono">{g["jid"]}</span>
                  <%= if g["locked"] do %>
                    <span class="text-[11px] text-amber-300">locked</span>
                  <% end %>
                  <%= if g["announce"] do %>
                    <span class="text-[11px] text-amber-300">announce</span>
                  <% end %>
                </summary>
                <div class="px-5 pb-4 text-xs border-t border-white/[0.06] pt-3 pw-muted-text space-y-1.5 bg-black/15">
                  <div class="pw-dim-text mb-2.5">
                    Creator {g["creator"]}. Invite
                    <code class="pw-text pw-font-mono">{g["invite_code"]}</code>
                    <%= if (g["description"] || "") != "" do %>
                      {g["description"]}
                    <% end %>
                  </div>
                  <%= for p <- g["participants"] || [] do %>
                    <div class="pw-font-mono">
                      {p["jid"]}
                      <span class={
                        if(p["role"] in ["admin", "superadmin"],
                          do: "pw-accent-text ml-2",
                          else: "pw-dim-text ml-2"
                        )
                      }>
                        {p["role"] || "member"}
                      </span>
                    </div>
                  <% end %>
                </div>
              </details>
              <button
                phx-click="ask_delete_group"
                phx-value-jid={g["jid"]}
                phx-value-subject={g["subject"]}
                class="mt-3 shrink-0 pw-btn-danger pw-btn-sm"
              >
                Delete group
              </button>
            </div>
          </div>
        <% end %>
      </div>
    </div>
    """
  end

  defp pairings_panel(assigns) do
    ~H"""
    <div class="grid lg:grid-cols-2 gap-6">
      <div class="space-y-3.5">
        <div>
          <h2 class="text-sm font-semibold flex items-center gap-2">
            Pending pairing approvals <span class="pw-badge">{length(@pairings)}</span>
          </h2>
          <p class="text-xs pw-muted-text mt-1">
            Enter the 8-character code shown on the client to simulate phone approval.
          </p>
        </div>

        <%= if @pairings == [] do %>
          <div class="pw-panel border-dashed rounded-2xl p-10 text-center text-xs pw-muted-text">
            No pending pairing requests.
          </div>
        <% end %>

        <%= for p <- @pairings do %>
          <div class="pw-panel rounded-2xl p-5">
            <div class="flex items-center justify-between text-sm">
              <span class="pw-font-mono pw-accent-text font-medium">{p.phone_jid}</span>
              <span class="text-xs pw-muted-text">{p.platform || "Unknown"}</span>
              <span class="pw-badge ml-2">{p.status}</span>
            </div>
            <div class="text-[11px] pw-dim-text pw-font-mono mt-1">ref {p.ref_id}</div>
            <form id={"approve-#{p.ref_id}"} phx-submit="approve" class="mt-4 flex flex-wrap gap-2.5">
              <input type="hidden" name="ref" value={p.ref_id} />
              <input
                type="text"
                name="code"
                maxlength="8"
                placeholder="XXXXXXXX"
                class="pw-input px-3.5 py-2 w-40 text-sm pw-font-mono tracking-[0.12em] text-center"
                value={Map.get(@approve_code, p.ref_id, "")}
              />
              <button type="submit" class="pw-btn-primary px-4 py-2">
                Approve
              </button>
            </form>
          </div>
        <% end %>
      </div>

      <div class="space-y-3.5">
        <div class="flex items-center justify-between">
          <h2 class="text-sm font-semibold flex items-center gap-2">
            Pending mobile OTP codes <span class="pw-badge">{length(@mobile_regs)}</span>
          </h2>
          <%= if @mobile_regs != [] do %>
            <button phx-click="ask_clear_mobile_codes" class="pw-btn-danger pw-btn-sm">
              Clear all
            </button>
          <% end %>
        </div>
        <p class="text-xs pw-muted-text -mt-2">
          Codes generated by <code class="pw-font-mono">/v2/code</code>
          during native mobile registration.
        </p>

        <%= if @mobile_regs == [] do %>
          <div class="pw-panel border-dashed rounded-2xl p-10 text-center text-xs pw-muted-text">
            No pending OTP codes.
          </div>
        <% end %>

        <%= for r <- @mobile_regs do %>
          <div class="pw-panel rounded-2xl px-5 py-3.5 flex items-center justify-between gap-3">
            <div class="flex items-center gap-4 text-sm">
              <button
                type="button"
                data-copy={r.code}
                title="Click to copy code"
                class="pw-font-mono pw-accent-2-text font-semibold text-base cursor-pointer hover:opacity-80 bg-transparent border-0 p-0"
              >{r.code}</button>
              <div>
                <div class="text-xs pw-text pw-font-mono">{r.phone}</div>
                <div class="text-[11px] pw-dim-text">{r.method}. Expires in {r.expires_in}s</div>
              </div>
            </div>
            <button
              phx-click="delete_mobile_code"
              phx-value-phone={r.phone}
              class="pw-btn-ghost pw-btn-sm"
            >
              Delete
            </button>
          </div>
        <% end %>
      </div>
    </div>
    """
  end

  defp media_panel(assigns) do
    ~H"""
    <div class="space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <form
          id="media-search"
          phx-change="search_media"
          class="flex-1 min-w-[240px] max-w-xl relative"
        >
          <span class="absolute left-3.5 top-1/2 -translate-y-1/2 size-4 pw-dim-text pointer-events-none"><.nav_icon name="search" /></span>
          <input
            type="search"
            name="q"
            value={@media_query}
            phx-debounce="150"
            placeholder="Filter media paths…"
            class="w-full pw-input pl-10 pr-4 py-2.5 text-sm"
          />
        </form>
        <%= if @media_count > 0 do %>
          <button phx-click="ask_clear_media" class="pw-btn-danger px-3.5 py-2.5">
            Delete all media ({@media_count})
          </button>
        <% end %>
      </div>

      <%= if @visible_media == [] do %>
        <div class="pw-panel border-dashed rounded-2xl p-14 text-center text-sm pw-muted-text">
          No media stored.
        </div>
      <% else %>
        <div class="pw-panel rounded-2xl pw-divide max-h-[72vh] overflow-y-auto">
          <%= for m <- Enum.take(@visible_media, 200) do %>
            <div class="px-5 py-3 flex items-center justify-between text-xs pw-font-mono hover:bg-white/[0.02]">
              <span class="pw-text truncate pr-4">{m.path}</span>
              <div class="flex items-center gap-3 shrink-0">
                <span class="pw-muted-text">{Float.round(m.size / 1024, 1)} KB</span>
                <button
                  phx-click="delete_media"
                  phx-value-path={m.path}
                  class="pw-btn-danger pw-btn-sm"
                >
                  Delete
                </button>
              </div>
            </div>
          <% end %>
        </div>
      <% end %>
    </div>
    """
  end

  defp traffic_panel(assigns) do
    ~H"""
    <div class="space-y-3.5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2">
          <button
            phx-click="toggle_traffic_pause"
            class={if(@traffic_paused, do: "pw-btn-primary", else: "pw-btn-ghost")}
          >
            {if @traffic_paused, do: "▶ Resume stream", else: "⏸ Pause stream"}
          </button>
          <button phx-click="clear_traffic" class="pw-btn-ghost">Clear view</button>
        </div>
        <span class="text-xs pw-muted-text">Last {@traffic_limit} decoded stanzas, newest first</span>
      </div>

      <div class="relative">
        <div
          :if={@traffic_empty}
          class="absolute inset-0 z-10 flex items-center justify-center pw-panel rounded-2xl text-xs pw-muted-text pointer-events-none"
        >
          Waiting for stanzas…
        </div>
        <div
          id="traffic"
          phx-update="stream"
          class="pw-panel rounded-2xl p-3 pw-font-mono text-xs overflow-y-auto max-h-[72vh] min-h-[300px]"
        >
          <div
            :for={{dom_id, e} <- @streams.traffic}
            id={dom_id}
            class="py-2 px-3 rounded-lg pw-feed-row leading-relaxed transition-colors"
          >
            <span class={"inline-block w-14 font-semibold " <> (if e[:dir] == :in, do: "text-sky-400", else: "pw-accent-text")}>
              {if e[:dir] == :in, do: "▼ IN", else: "▲ OUT"}
            </span>
            <span class="pw-text ml-2 font-semibold">{e[:tag] || "?"}</span>
            <span class="pw-muted-text ml-2">{e[:jid]}</span>
            <span class="pw-dim-text ml-2">{summary_line(e)}</span>
          </div>
        </div>
      </div>
    </div>
    """
  end

  defp console_panel(assigns) do
    ~H"""
    <div class="space-y-3.5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <button
            phx-click="toggle_log_pause"
            class={if(@log_paused, do: "pw-btn-primary", else: "pw-btn-ghost")}
          >
            {if @log_paused, do: "▶ Resume", else: "⏸ Pause"}
          </button>
          <button phx-click="clear_logs" class="pw-btn-ghost">Clear</button>
          <div class="pw-theme-switch ml-1">
            <%= for {id, label} <- [{"all", "All"}, {"info", "Info"}, {"warning", "Warn"}, {"error", "Error"}] do %>
              <button
                phx-click="set_log_level"
                phx-value-level={id}
                class={"px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer border transition " <>
                  if(@log_level == id, do: "pw-filter-active", else: "bg-transparent pw-muted-text border-transparent")}
              >
                {label}
              </button>
            <% end %>
          </div>
        </div>
        <form id="log-search" phx-change="search_logs" class="flex-1 min-w-[180px] max-w-xs relative">
          <span class="absolute left-3 top-1/2 -translate-y-1/2 size-3.5 pw-dim-text pointer-events-none"><.nav_icon name="search" /></span>
          <input
            type="search"
            name="q"
            value={@log_query}
            phx-debounce="150"
            placeholder="Filter output…"
            class="w-full pw-input pl-9 pr-3 py-2 text-xs pw-font-mono"
          />
        </form>
      </div>

      <%= if @visible_logs == [] do %>
        <div class="pw-panel border-dashed rounded-2xl p-14 text-center text-xs pw-muted-text">
          {if @logs == [], do: "No log output yet.", else: "No log lines match the filter."}
        </div>
      <% else %>
        <div class="pw-panel-deep rounded-2xl p-3 pw-font-mono text-[11px] leading-relaxed overflow-y-auto max-h-[72vh] space-y-0.5">
          <%= for l <- @visible_logs do %>
            <div class="flex gap-2.5 items-start px-2.5 py-1 rounded-md pw-feed-row">
              <span class="pw-dim-text shrink-0">{fmt_log_time(l.time)}</span>
              <span class={"shrink-0 uppercase w-14 font-semibold " <> log_level_class(l.level)}>{l.level}</span>
              <span class="pw-text opacity-90 whitespace-pre-wrap break-words flex-1">{l.message}</span>
            </div>
          <% end %>
        </div>
      <% end %>
      <div class="text-[11px] pw-dim-text">
        Live server output, last 200 lines. Same stream as the server terminal.
      </div>
    </div>
    """
  end

  defp apk_panel(assigns) do
    ~H"""
    <div class="grid lg:grid-cols-2 gap-6">
      <div class="pw-panel rounded-2xl p-6 space-y-4">
        <div>
          <h2 class="text-sm font-semibold">Build a patched WhatsApp APK</h2>
          <p class="text-xs pw-muted-text mt-1">
            Upload stock <span class="pw-font-mono">base.apk</span>
            (and split APKs from your WhatsApp APKM/bundle for full compatibility).
            The server patches Noise root CA, registration public key, pin-free network config, media TLS trust and adds the in-process redirect + PrivWa overlay bubble. No WhatsApp APK is bundled with PrivWa or Docker.
          </p>
        </div>
        <div class="pw-panel-deep rounded-xl p-3.5 text-xs space-y-1.5">
          <div class="pw-dim-text">Patching for public endpoint</div>
          <div class="pw-font-mono pw-accent-text break-all">
            {@public_host || "No tunnel endpoint yet. Start the tunnel first."}
          </div>
        </div>
        <form action="/api/apk/patch" method="post" enctype="multipart/form-data" class="space-y-4">
          <input type="hidden" name="html" value="1" />
          <div>
            <label class="block text-[11px] pw-muted-text mb-1.5">Stock APK files (select base.apk and all split_config.*.apk files)</label>
            <input
              type="file"
              name="files[]"
              multiple
              accept=".apk,application/vnd.android.package-archive"
              class="w-full text-xs pw-input rounded-xl p-3 file:mr-3 file:rounded-lg file:border-0 file:px-3 file:py-1.5 file:bg-rose-500/15 file:text-rose-200"
            />
          </div>
          <button type="submit" class="pw-btn-primary px-4 py-2.5 text-xs">Upload &amp; patch APK</button>
        </form>
      </div>

      <div class="pw-panel rounded-2xl p-6 space-y-4">
        <div>
          <h2 class="text-sm font-semibold">WA Web connector shim</h2>
          <p class="text-xs pw-muted-text mt-1">
            Connect a browser session on <span class="pw-font-mono">https://web.whatsapp.com</span>
            to this PrivWa server (QR or pairing code, tunnel transport + Noise CA patch).
          </p>
        </div>
        <div class="flex flex-wrap gap-2">
          <a href="/connect_private_server.js" target="_blank" class="pw-btn-ghost pw-btn-sm">Download connect_private_server.js</a>
          <a href="/api/noise" target="_blank" class="pw-btn-ghost pw-btn-sm">View /api/noise endpoint</a>
        </div>
        <div class="text-xs pw-muted-text space-y-2 leading-relaxed">
          <p><strong>How to connect WA Web:</strong></p>
          <ol class="list-decimal list-inside space-y-1">
            <li>
              Open <span class="pw-font-mono">https://web.whatsapp.com</span>
              in Chrome and open DevTools Console.
            </li>
            <li>
              Optional: override endpoint first (recommended when using a public tunnel):<br />
              <code class="pw-font-mono text-[11px] block bg-black/30 rounded-lg p-2 mt-1 break-all">window.__waPrivConfig = &#123; tunnel: "http://{@public_host ||
                "PUBLIC_HOST:PORT"}" &#125;;</code>
            </li>
            <li>
              Paste the contents of <span class="pw-font-mono">connect_private_server.js</span>
              into the console (Chrome allows user-pasted console code; allow the helper popup when prompted).
            </li>
            <li>
              Choose <em>Link with phone number</em>
              on WA Web and enter the pairing code on your Android phone under Linked devices → Link a device → Link with phone number instead.
            </li>
          </ol>
        </div>
        <div class="text-xs pw-muted-text space-y-2 leading-relaxed border-t border-white/5 pt-3">
          <p><strong>After installing patched APK on a fresh device:</strong></p>
          <p>
            Use <span class="pw-font-mono">patch_apk.py install --dir DIR</span>
            from the host (with <span class="pw-font-mono">WA_SERVER_API=http://PUBLIC_HOST:PORT</span>) — it installs all splits, installs the root CA, patches decompressed
            <span class="pw-font-mono">libs.spo</span>
            native keys, and preloads overlay endpoint prefs. Or run
            <span class="pw-font-mono">adb install-multiple</span> from the downloaded zip.
          </p>
        </div>
      </div>
    </div>
    """
  end

  defp tools_panel(assigns) do
    ~H"""
    <div class="grid lg:grid-cols-2 gap-6">
      <div class="pw-panel rounded-2xl p-6 space-y-4">
        <div>
          <h2 class="text-sm font-semibold">Inject stanza</h2>
          <p class="text-xs pw-muted-text mt-1">
            Sends a message stanza to a connected JID (queued if offline).
          </p>
        </div>
        <form id="inject-form" phx-submit="inject" class="space-y-3">
          <div>
            <label class="block text-[11px] pw-muted-text mb-1.5">Recipient JID</label>
            <input
              type="text"
              name="to"
              placeholder="to JID (…:1@s.whatsapp.net)"
              class="w-full pw-input px-3.5 py-2.5 text-xs pw-font-mono"
            />
          </div>
          <div>
            <label class="block text-[11px] pw-muted-text mb-1.5">Sender JID (optional)</label>
            <input
              type="text"
              name="from"
              placeholder="from JID (optional)"
              class="w-full pw-input px-3.5 py-2.5 text-xs pw-font-mono"
            />
          </div>
          <div>
            <label class="block text-[11px] pw-muted-text mb-1.5">Message</label>
            <input
              type="text"
              name="text"
              placeholder="message text"
              class="w-full pw-input px-3.5 py-2.5 text-xs"
            />
          </div>
          <div class="pt-1">
            <button type="submit" class="pw-btn-primary px-4 py-2">Send stanza</button>
          </div>
        </form>
      </div>

      <div class="space-y-6">
        <div class="pw-panel rounded-2xl p-6 space-y-4">
          <div>
            <h2 class="text-sm font-semibold">Outbound webhook</h2>
            <p class="text-xs pw-muted-text mt-1">
              POST message stanzas as JSON to this URL. Leave empty to disable.
            </p>
          </div>
          <form id="webhook-form" phx-submit="save_webhook" class="flex flex-wrap gap-2.5">
            <input
              type="text"
              name="url"
              value={@webhook_url}
              placeholder="http://127.0.0.1:9000/hook"
              class="flex-1 min-w-[200px] pw-input px-3.5 py-2.5 text-xs pw-font-mono"
            />
            <button type="submit" class="pw-btn-primary px-4 py-2">Save</button>
          </form>
        </div>

        <div class="rounded-2xl p-6 space-y-3 bg-rose-950/20 border border-rose-500/20">
          <div class="flex items-center gap-2">
            <span class="size-4 text-rose-400"><.nav_icon name="alert" /></span>
            <h2 class="text-sm font-semibold text-rose-400">Danger zone</h2>
          </div>
          <p class="text-xs pw-muted-text">Irreversible data operations on the private server.</p>
          <div class="flex flex-wrap gap-2.5 pt-1">
            <button phx-click="ask_delete_all_accounts" class="pw-btn-danger px-3.5 py-2">
              Delete all accounts
            </button>
            <button phx-click="ask_clear_media" class="pw-btn-danger px-3.5 py-2">
              Clear media store
            </button>
          </div>
        </div>
      </div>
    </div>
    """
  end

  ## ── Events ───────────────────────────────────────────────────────────

  def handle_event("switch_tab", %{"tab" => tab}, socket) do
    {:noreply, push_patch(socket, to: "/?tab=#{normalize_tab(tab)}", replace: true)}
  end

  def handle_event("dismiss_toast", _, socket), do: {:noreply, assign(socket, :toast, nil)}
  def handle_event("cancel_confirm", _, socket), do: {:noreply, assign(socket, :confirm, nil)}

  def handle_event("search_accounts", %{"q" => q}, socket) do
    {:noreply,
     socket
     |> assign(:account_query, q)
     |> assign(:visible_accounts, filter_accounts(socket.assigns.accounts, q))}
  end

  def handle_event("search_groups", %{"q" => q}, socket) do
    {:noreply,
     socket
     |> assign(:group_query, q)
     |> assign(:visible_groups, filter_groups(socket.assigns.groups, q))}
  end

  def handle_event("search_media", %{"q" => q}, socket) do
    {:noreply,
     socket
     |> assign(:media_query, q)
     |> assign(:visible_media, filter_media(socket.assigns.media_blobs, q))}
  end

  # ── Confirmation prompts
  def handle_event("ask_delete_account", %{"phone" => phone} = params, socket) do
    comp = params["companions"] || "0"

    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete account #{phone}?",
       message:
         "Removes the primary and #{comp} linked companion(s), Signal prekeys, offline queues, app-state sync keys and active sessions for this number.",
       label: "Delete account",
       action: {:delete_account, phone}
     })}
  end

  def handle_event("ask_delete_all_accounts", _, socket) do
    n = length(socket.assigns.accounts)

    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete ALL accounts?",
       message:
         "This permanently deletes all #{n} accounts, their companions, Signal keys, sessions and offline queues. Devices will have to re-register.",
       label: "Delete all accounts",
       action: :delete_all_accounts
     })}
  end

  def handle_event("ask_delete_device", %{"jid" => jid}, socket) do
    {:noreply,
     assign(socket, :confirm, %{
       title: "Remove companion device?",
       message: "Unlinks #{jid}, clears its prekeys/queues and disconnects its session.",
       label: "Remove device",
       action: {:delete_device, jid}
     })}
  end

  def handle_event("ask_delete_group", %{"jid" => jid, "subject" => subject}, socket) do
    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete group “#{subject}”?",
       message: "Removes the group and its membership list from the server.",
       label: "Delete group",
       action: {:delete_group, jid}
     })}
  end

  def handle_event("ask_delete_all_groups", _, socket) do
    n = length(socket.assigns.groups)

    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete ALL groups?",
       message:
         "This permanently deletes all #{n} groups and their membership lists from the server.",
       label: "Delete all groups",
       action: :delete_all_groups
     })}
  end

  def handle_event("ask_clear_mobile_codes", _, socket) do
    {:noreply,
     assign(socket, :confirm, %{
       title: "Clear all pending OTP codes?",
       message:
         "Deletes all in-flight SMS/voice OTP codes. New requests will generate fresh codes.",
       label: "Clear codes",
       action: :clear_mobile_codes
     })}
  end

  def handle_event("ask_clear_media", _, socket) do
    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete all stored media?",
       message:
         "Permanently deletes all #{socket.assigns.media_count} media blobs from disk. This cannot be undone.",
       label: "Delete all media",
       action: :clear_media
     })}
  end

  # ── Confirmed actions
  def handle_event("confirm_action", _, socket) do
    case socket.assigns.confirm && socket.assigns.confirm.action do
      {:delete_account, phone} ->
        case WA.Core.Accounts.remove_account(phone) do
          :ok ->
            {:noreply,
             socket
             |> assign(:confirm, nil)
             |> refresh_lists()
             |> toast(:info, "Deleted account #{phone}")}

          {:error, r} ->
            {:noreply,
             socket
             |> assign(:confirm, nil)
             |> toast(:error, "Could not delete #{phone}: #{inspect(r)}")}
        end

      :delete_all_accounts ->
        phones = Enum.map(socket.assigns.accounts, & &1.phone)

        {ok, fail} =
          Enum.reduce(phones, {0, 0}, fn phone, {ok, fail} ->
            case WA.Core.Accounts.remove_account(phone) do
              :ok -> {ok + 1, fail}
              _ -> {ok, fail + 1}
            end
          end)

        orphan_devices = WA.Core.Store.list_devices() |> Enum.map(fn {jid, _} -> jid end)

        Enum.each(orphan_devices, fn jid ->
          WA.Core.Store.delete(:devices, jid)
          WA.Core.Store.delete(:queues, jid)
        end)

        {:noreply,
         socket
         |> assign(:confirm, nil)
         |> refresh_lists()
         |> toast(
           :info,
           "Deleted #{ok} account(s)#{if(fail > 0, do: " (#{fail} failed)", else: "")}"
         )}

      {:delete_device, jid} ->
        case WA.Core.Devices.remove(jid) do
          {:ok, _} ->
            {:noreply,
             socket
             |> assign(:confirm, nil)
             |> refresh_lists()
             |> toast(:info, "Removed device #{jid}")}

          {:error, _r} ->
            WA.Core.Store.delete(:devices, jid)

            {:noreply,
             socket
             |> assign(:confirm, nil)
             |> refresh_lists()
             |> toast(:info, "Removed device #{jid}")}
        end

      {:delete_group, jid} ->
        case WA.Features.Groups.delete(jid) do
          :ok ->
            {:noreply,
             socket |> assign(:confirm, nil) |> refresh_lists() |> toast(:info, "Deleted group")}

          {:error, r} ->
            {:noreply,
             socket
             |> assign(:confirm, nil)
             |> toast(:error, "Could not delete group: #{inspect(r)}")}
        end

      :delete_all_groups ->
        jids = Enum.map(socket.assigns.groups, & &1["jid"])

        {ok, fail} =
          Enum.reduce(jids, {0, 0}, fn jid, {ok, fail} ->
            case WA.Features.Groups.delete(jid) do
              :ok -> {ok + 1, fail}
              _ -> {ok, fail + 1}
            end
          end)

        {:noreply,
         socket
         |> assign(:confirm, nil)
         |> refresh_lists()
         |> toast(
           :info,
           "Deleted #{ok} group(s)#{if(fail > 0, do: " (#{fail} failed)", else: "")}"
         )}

      :clear_mobile_codes ->
        Enum.each(socket.assigns.mobile_regs, fn r ->
          WA.Core.Store.delete(:config, "mobile_registration:" <> to_string(r.phone))
        end)

        {:noreply,
         socket
         |> assign(:confirm, nil)
         |> refresh_lists()
         |> toast(:info, "Cleared pending OTP codes")}

      :clear_media ->
        Enum.each(WA.Features.Media.list(), fn m -> WA.Features.Media.delete(m.path) end)

        {:noreply,
         socket |> assign(:confirm, nil) |> refresh_lists() |> toast(:info, "Media store cleared")}

      _ ->
        {:noreply, assign(socket, :confirm, nil)}
    end
  end

  # ── Direct actions
  def handle_event("delete_mobile_code", %{"phone" => phone}, socket) do
    WA.Core.Store.delete(:config, "mobile_registration:" <> phone)
    {:noreply, socket |> refresh_lists() |> toast(:info, "Deleted OTP code for #{phone}")}
  end

  def handle_event("kick_session", %{"jid" => jid}, socket) do
    n = kick_jid(jid)
    {:noreply, refresh_lists(socket) |> toast(:info, "Kicked #{n} session(s) for #{jid}")}
  end

  def handle_event("clear_queue", %{"jid" => jid}, socket) do
    items = WA.Core.Store.take_queue(jid)

    {:noreply,
     refresh_lists(socket) |> toast(:info, "Cleared #{length(items)} queued stanza(s) for #{jid}")}
  end

  def handle_event("delete_media", %{"path" => path}, socket) do
    WA.Features.Media.delete(path)
    {:noreply, refresh_lists(socket) |> toast(:info, "Deleted media blob")}
  end

  def handle_event("approve", %{"ref" => ref, "code" => code}, socket) do
    code = String.trim(code)

    socket =
      case WA.Features.Pairing.approve(ref, code) do
        :ok ->
          socket
          |> assign(:pairings, WA.Features.Pairing.list_pending())
          |> toast(:info, "Approved pairing #{String.slice(ref, 0, 8)}…")

        {:error, reason} ->
          Logger.warning("approve failed: #{inspect(reason)}")
          socket |> toast(:error, "Approve failed: #{inspect(reason)}")
      end

    {:noreply, assign(socket, :approve_code, Map.put(socket.assigns.approve_code, ref, code))}
  end

  def handle_event("inject", %{"to" => to, "text" => text} = params, socket) do
    to = String.trim(to)

    socket =
      if to == "" do
        toast(socket, :error, "Inject: 'to' JID is required")
      else
        node =
          WA.Session.inject_message_node(%{
            "to" => to,
            "text" => text,
            "from" => String.trim(params["from"] || "")
          })

        case WA.Session.inject(to, node) do
          %{delivered: true} -> toast(socket, :info, "Delivered stanza to #{to}")
          %{queued: true} -> toast(socket, :info, "Queued stanza for #{to} (offline)")
        end
      end

    {:noreply, socket}
  end

  def handle_event("save_webhook", %{"url" => url}, socket) do
    :ok = WA.Features.Webhook.set_url(url)

    {:noreply,
     socket |> assign(:webhook_url, WA.Features.Webhook.url()) |> toast(:info, "Webhook updated")}
  end

  def handle_event("toggle_traffic_pause", _, socket),
    do: {:noreply, assign(socket, :traffic_paused, !socket.assigns.traffic_paused)}

  def handle_event("search_logs", %{"q" => q}, socket) do
    q = to_string(q)

    {:noreply,
     socket
     |> assign(:log_query, q)
     |> assign(:visible_logs, filter_logs(socket.assigns.logs, q, socket.assigns.log_level))}
  end

  def handle_event("set_log_level", %{"level" => level}, socket) do
    level = if level in ["info", "warning", "error"], do: level, else: "all"

    {:noreply,
     socket
     |> assign(:log_level, level)
     |> assign(:visible_logs, filter_logs(socket.assigns.logs, socket.assigns.log_query, level))}
  end

  def handle_event("toggle_log_pause", _, socket),
    do: {:noreply, assign(socket, :log_paused, !socket.assigns.log_paused)}

  def handle_event("clear_logs", _, socket) do
    WA.Core.LogRing.clear()
    {:noreply, socket |> assign(:logs, []) |> assign(:visible_logs, [])}
  end

  def handle_event("clear_traffic", _, socket) do
    {:noreply, socket |> stream(:traffic, [], reset: true) |> assign(:traffic_empty, true)}
  end

  ## ── Info handlers ────────────────────────────────────────────────────

  def handle_info({:stanza, entry}, socket) do
    if socket.assigns.traffic_paused do
      {:noreply, socket}
    else
      {:noreply,
       socket
       |> stream_insert(:traffic, traffic_item(entry), at: 0, limit: @traffic_limit)
       |> assign(:traffic_empty, false)}
    end
  end

  def handle_info({:log, entry}, socket) do
    if socket.assigns.log_paused do
      {:noreply, socket}
    else
      logs = [entry | socket.assigns.logs] |> Enum.take(200)
      socket = assign(socket, :logs, logs)

      # Only re-filter/render the list when the Console tab is actually shown.
      socket =
        if socket.assigns.tab == "console" do
          assign(
            socket,
            :visible_logs,
            filter_logs(logs, socket.assigns.log_query, socket.assigns.log_level)
          )
        else
          socket
        end

      {:noreply, socket}
    end
  end

  def handle_info(:tick, socket) do
    Process.send_after(self(), :tick, 1000)
    {:noreply, tick(socket)}
  end

  def handle_info(:clear_toast, socket), do: {:noreply, assign(socket, :toast, nil)}

  ## ── Helpers ──────────────────────────────────────────────────────────

  # 1s tick: cheap metrics every second; the heavier list/sys snapshots are
  # throttled (2s) and the media blob list is only loaded on the Media tab.
  defp tick(socket) do
    now = System.monotonic_time(:millisecond)

    socket =
      socket
      |> assign(:summary, displayed_summary(WA.Core.Telemetry.summary()))
      |> assign(:connected, WA.Core.Telemetry.connected_jids())
      |> assign(:media_count, WA.Features.Media.count())

    socket =
      if now - socket.assigns.last_sys_refresh >= 1000, do: refresh_sys(socket, now), else: socket

    socket =
      if now - socket.assigns.last_lists_refresh >= 2000,
        do: refresh_lists(socket, now),
        else: socket

    socket
  end

  defp refresh_lists(socket, now \\ nil) do
    now = now || System.monotonic_time(:millisecond)
    accounts = WA.Core.Accounts.list_accounts()
    groups = list_groups()

    media_blobs =
      if socket.assigns.tab == "media",
        do: WA.Features.Media.list(),
        else: socket.assigns.media_blobs

    socket
    |> assign(:summary, displayed_summary(WA.Core.Telemetry.summary()))
    |> assign(:connected, WA.Core.Telemetry.connected_jids())
    |> assign(:accounts, accounts)
    |> assign(:groups, groups)
    |> assign(:visible_groups, filter_groups(groups, socket.assigns.group_query))
    |> assign(:visible_accounts, filter_accounts(accounts, socket.assigns.account_query))
    |> assign(:mobile_regs, WA.Features.MobileRegistration.list_pending())
    |> assign(:pairings, WA.Features.Pairing.list_pending())
    |> assign(:media_blobs, media_blobs)
    |> assign(:visible_media, filter_media(media_blobs, socket.assigns.media_query))
    |> assign(:media_count, WA.Features.Media.count())
    |> assign(:tunnel_host, tunnel_host())
    |> assign(:public_host, public_host())
    |> assign(:reg_base_url, registration_base_url())
    |> assign(:last_lists_refresh, now)
  end

  defp refresh_sys(socket, now \\ nil) do
    now = now || System.monotonic_time(:millisecond)
    # top_procs walks every BEAM process — only compute it on the Overview tab.
    snapshot = WA.Core.SysInfo.snapshot(top_procs: socket.assigns.tab == "overview")
    socket |> assign(:sys, snapshot) |> assign(:last_sys_refresh, now)
  end

  defp kick_jid(jid) do
    pids = Registry.lookup(WA.SessionRegistry, {:jid, jid}) |> Enum.map(&elem(&1, 0))
    Enum.each(pids, &GenServer.cast(&1, :kick))
    length(pids)
  end

  defp toast(socket, kind, text) do
    Process.send_after(self(), :clear_toast, 3500)
    assign(socket, :toast, %{kind: kind, text: text})
  end

  defp filter_logs(logs, q, level) do
    q = String.downcase(String.trim(to_string(q)))

    Enum.filter(logs, fn l ->
      level_ok = level == "all" or Atom.to_string(l.level) == level
      q_ok = q == "" or String.contains?(String.downcase(l.message), q)
      level_ok and q_ok
    end)
  end

  defp fmt_log_time(ms) when is_integer(ms) do
    ms |> DateTime.from_unix!(:millisecond) |> Calendar.strftime("%H:%M:%S")
  end

  defp fmt_log_time(_), do: "--:--:--"

  defp log_level_class(:error), do: "text-rose-400"
  defp log_level_class(:warning), do: "text-amber-400"
  defp log_level_class(:info), do: "text-sky-300"
  defp log_level_class(_), do: "pw-dim-text"

  defp filter_media(blobs, q) do
    q = String.downcase(String.trim(to_string(q)))

    if q == "",
      do: Enum.reverse(blobs),
      else: Enum.filter(blobs, fn m -> String.contains?(String.downcase(m.path), q) end)
  end

  defp filter_groups(groups, query) do
    tokens = query_tokens(query)
    if tokens == [], do: groups, else: Enum.filter(groups, &group_matches?(&1, tokens))
  end

  defp filter_accounts(accounts, query) do
    tokens = query_tokens(query)
    if tokens == [], do: accounts, else: Enum.filter(accounts, &account_matches?(&1, tokens))
  end

  defp query_tokens(query),
    do: query |> to_string() |> String.downcase() |> String.split(@whitespace_regex, trim: true)

  defp group_matches?(g, tokens) do
    participants =
      (g["participants"] || [])
      |> Enum.flat_map(fn p -> [p["jid"], p["lid"], p["role"]] end)
      |> Enum.reject(&is_nil/1)

    haystack =
      [g["subject"], g["jid"], g["description"], g["creator"], g["invite_code"] | participants]
      |> Enum.reject(&is_nil/1)
      |> Enum.join(" ")
      |> String.downcase()

    Enum.all?(tokens, &String.contains?(haystack, &1))
  end

  defp account_matches?(a, tokens) do
    devices =
      List.wrap(a.devices)
      |> Enum.flat_map(fn d -> [d["jid"], d["lid"], d["platform"]] end)
      |> Enum.reject(&is_nil/1)

    haystack =
      [a.phone, a.lid_user, a.phone && a.phone <> "@s.whatsapp.net" | devices]
      |> Enum.reject(&is_nil/1)
      |> Enum.join(" ")
      |> String.downcase()

    Enum.all?(tokens, &String.contains?(haystack, &1))
  end

  defp summary_line(entry) do
    node = entry[:node]

    if is_map(node) do
      (node["attrs"] || [])
      |> Enum.take(3)
      |> Enum.map_join(" ", fn {k, v} -> "#{k}=#{v}" end)
    else
      ""
    end
  end

  defp mb(bytes) when is_integer(bytes), do: Float.round(bytes / 1_048_576, 1)
  defp mb(_), do: 0.0

  defp fmt_num(nil), do: "n/a"
  defp fmt_num(v) when is_float(v), do: :erlang.float_to_binary(v, decimals: 2)
  defp fmt_num(v), do: to_string(v)

  defp fmt_uptime(ms) when is_integer(ms) and ms >= 0 do
    s = div(ms, 1000)
    d = div(s, 86_400)
    h = div(rem(s, 86_400), 3600)
    m = div(rem(s, 3600), 60)
    sec = rem(s, 60)

    cond do
      d > 0 -> "#{d}d #{h}h #{m}m"
      h > 0 -> "#{h}h #{m}m #{sec}s"
      m > 0 -> "#{m}m #{sec}s"
      true -> "#{sec}s"
    end
  end

  defp fmt_uptime(_), do: "n/a"

  defp bar_pct(nil), do: 0
  defp bar_pct(v) when is_number(v), do: v |> max(0) |> min(100) |> round()

  defp host_used_pct(%{os_mem_total: total, os_mem_available: avail})
       when is_integer(total) and is_integer(avail) and total > 0 do
    (total - avail) / total * 100
  end

  defp host_used_pct(_), do: nil

  defp host_mem_label(%{os_mem_total: total, os_mem_available: avail})
       when is_integer(total) and is_integer(avail) and total > 0 do
    "#{bar_pct((total - avail) / total * 100)}% host used"
  end

  defp host_mem_label(_), do: "host RAM n/a"

  defp badge_count(assigns, "accounts"),
    do: if(assigns.accounts != [], do: length(assigns.accounts), else: nil)

  defp badge_count(assigns, "groups"),
    do: if(assigns.groups != [], do: length(assigns.groups), else: nil)

  defp badge_count(assigns, "pairings"),
    do: if(assigns.pairings != [], do: length(assigns.pairings), else: nil)

  defp badge_count(assigns, "media"),
    do: if(assigns.media_count > 0, do: assigns.media_count, else: nil)

  defp badge_count(assigns, "console") do
    n = Enum.count(assigns.logs, fn l -> l.level in [:error, :warning] end)
    if n > 0, do: n, else: nil
  end

  defp badge_count(_, _), do: nil

  defp tab_title(tab),
    do: Enum.find_value(@nav, tab, fn {id, label} -> if id == tab, do: label end)

  defp tab_subtitle("overview"), do: "Server vitals, client endpoints and runtime health"

  defp tab_subtitle("accounts"),
    do: "Registered numbers, linked companion devices and offline queues"

  defp tab_subtitle("groups"), do: "Communities hosted on this server and their membership"
  defp tab_subtitle("pairings"), do: "Companion approvals and native mobile registration codes"
  defp tab_subtitle("media"), do: "Encrypted blobs uploaded to the local media host"
  defp tab_subtitle("traffic"), do: "Real-time decoded protocol frames flowing through sessions"
  defp tab_subtitle("console"), do: "Live Elixir/OTP logger stream from the running server"

  defp tab_subtitle("apk"),
    do: "Upload stock WhatsApp APK(s), patch for this PrivWa endpoint, and download patched build"

  defp tab_subtitle(_), do: "Manual stanza injection, webhooks and maintenance"

  defp nav_class(true), do: "pw-nav-item pw-nav-active"
  defp nav_class(false), do: "pw-nav-item"

  defp toast_class(:info),
    do: "pw-toast pw-toast-info flex items-center gap-3 rounded-xl px-4 py-3 text-xs"

  defp toast_class(:error),
    do: "pw-toast pw-toast-error flex items-center gap-3 rounded-xl px-4 py-3 text-xs"

  defp kv(assigns) do
    ~H"""
    <div class="flex items-center justify-between gap-3 py-2">
      <dt class="pw-muted-text shrink-0">{@label}</dt>
      <dd class={[
        "pw-text text-right break-all font-medium",
        Map.get(assigns, :mono) && "pw-font-mono text-[11px] font-normal"
      ]}>
        {@value}
      </dd>
    </div>
    """
  end

  defp mini(assigns) do
    ~H"""
    <div class="pw-panel-deep rounded-xl px-3.5 py-3">
      <div class="text-[10.5px] pw-dim-text">{@label}</div>
      <div class="pw-text font-semibold mt-1 text-xs tabular-nums">{@value}</div>
    </div>
    """
  end

  defp stat(assigns) do
    accent = Map.get(assigns, :accent) || "pw-text"
    sub = Map.get(assigns, :sub)
    icon = Map.get(assigns, :icon) || "overview"

    assigns =
      assign(assigns, :accent_final, accent)
      |> assign(:sub_final, sub)
      |> assign(:icon_final, icon)

    ~H"""
    <div class="pw-panel rounded-2xl p-5">
      <div class="flex items-start justify-between">
        <div class="text-xs font-medium pw-muted-text">{@label}</div>
        <div class="size-4 pw-dim-text"><.nav_icon name={@icon_final} /></div>
      </div>
      <div class={"pw-stat-value " <> @accent_final}>{@value}</div>
      <div class="text-[11px] pw-dim-text mt-1">{@sub_final || "Live"}</div>
    </div>
    """
  end

  # ── Inline SVG icons (self-contained, no icon build step needed)
  defp nav_icon(assigns) do
    paths = icon_paths(assigns.name)
    assigns = assign(assigns, :paths, Phoenix.HTML.raw(paths))

    ~H"""
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.7"
      stroke-linecap="round"
      stroke-linejoin="round"
      class="w-full h-full"
    >
      {@paths}
    </svg>
    """
  end

  defp icon_paths("overview"),
    do:
      ~s(<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>)

  defp icon_paths("accounts"),
    do: ~s(<circle cx="12" cy="8" r="3.5"/><path d="M5 20v-1a7 7 0 0 1 14 0v1"/>)

  defp icon_paths("groups"),
    do:
      ~s(<circle cx="9" cy="8" r="3"/><path d="M3 20v-1a6 6 0 0 1 12 0v1"/><circle cx="17" cy="9" r="2"/><path d="M16 14.5A4.5 4.5 0 0 1 21 19v1"/>)

  defp icon_paths("pairings"),
    do: ~s(<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>)

  defp icon_paths("media"),
    do: ~s(<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5M12 15V3"/>)

  defp icon_paths("traffic"), do: ~s(<path d="M22 12h-4l-3 8L9 4l-3 8H2"/>)

  defp icon_paths("console"),
    do: ~s(<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>)

  defp icon_paths("pulse"), do: ~s(<path d="M2 12h4l3-8 4 16 3-8h6"/>)

  defp icon_paths("download"),
    do:
      ~s(<path d="M12 3v12m0 0l-4-4m4 4l4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>)

  defp icon_paths("upload"),
    do:
      ~s(<path d="M12 15V3m0 0L8 7m4-4l4 4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>)

  defp icon_paths("apk"),
    do:
      ~s(<rect x="5" y="2" width="14" height="20" rx="2.5"/><path d="M12 6v7m0 0l-3-3m3 3l3-3M9 18h6"/>)

  defp icon_paths("clock"), do: ~s(<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>)

  defp icon_paths("alert"),
    do:
      ~s(<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/>)

  defp icon_paths("search"), do: ~s(<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>)
  defp icon_paths("chevron"), do: ~s(<path d="M9 6l6 6-6 6"/>)

  defp icon_paths(_),
    do:
      ~s(<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1L7 17M17 7l2.1-2.1"/>)
end
