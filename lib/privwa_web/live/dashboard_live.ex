defmodule PrivWaWeb.DashboardLive do
  @moduledoc """
  Admin dashboard. This module owns the state, events and page shell. Each page
  renders from its own module in `dashboard/`.
  """

  use PrivWaWeb, :live_view
  require Logger
  import PrivWaWeb.Dashboard.Shared
  alias PrivWaWeb.Dashboard

  @traffic_limit 200
  @traffic_flush_ms 250
  @whitespace_regex Regex.import(~r/\s+/E)

  @nav [
    {"Monitor",
     [
       {"overview", "Overview"},
       {"traffic", "Live traffic"},
       {"console", "Console"},
       {"system", "System"}
     ]},
    {"Manage",
     [
       {"accounts", "Accounts"},
       {"groups", "Groups"},
       {"pairings", "Pairing & OTP"},
       {"media", "Media"}
     ]},
    {"Setup", [{"apk", "Client setup"}, {"tools", "Tools"}]}
  ]
  @tabs Enum.flat_map(@nav, fn {_group, items} -> items end)

  ## ── Lifecycle ────────────────────────────────────────────────────────

  def mount(params, session, socket) do
    tab = normalize_tab(params["tab"])

    # The page itself is behind the Login plug. This covers a websocket that
    # connects without a login: it must not reach any event handler.
    if PrivWaWeb.Login.logged_in?(session),
      do: {:ok, init_socket(socket, tab)},
      else: {:ok, redirect(socket, to: ~p"/login")}
  end

  def handle_params(params, _uri, socket) do
    tab = normalize_tab(params["tab"])
    changed? = socket.assigns.tab != tab

    socket =
      socket
      |> assign(:tab, tab)
      |> assign(:page_title, tab_title(tab))
      |> apply_params(tab, params)

    {:noreply, if(changed?, do: change_page(socket), else: socket)}
  end

  # Leaving Live traffic closes the open stanza. The pointer may have been over
  # the list, and the browser cannot report that it left.
  defp change_page(socket) do
    socket
    |> assign(:stanza, nil)
    |> assign(:traffic_held, false)
    |> refresh_lists()
    |> refresh_sys()
  end

  # Filters live in the URL so a view survives a refresh. Accounts are named by
  # LID rather than phone number, to keep numbers out of browser history.
  defp apply_params(socket, "accounts", params) do
    status = if params["status"] in ["online", "queued"], do: params["status"], else: "all"

    socket
    |> assign(:account_status, status)
    |> assign(:selected_account, params["account"])
  end

  defp apply_params(socket, "groups", params),
    do: assign(socket, :selected_group, params["group"])

  defp apply_params(socket, "console", params), do: put_log_level(socket, params["level"])

  defp apply_params(socket, "traffic", params) do
    socket
    |> assign(:traffic_dir, if(params["dir"] in ["in", "out"], do: params["dir"], else: "all"))
    |> assign(:traffic_type, params["type"] || "all")
  end

  defp apply_params(socket, _tab, _params), do: socket

  defp normalize_tab(t) when is_binary(t) do
    if Enum.any?(@tabs, fn {id, _} -> id == t end), do: t, else: "overview"
  end

  defp normalize_tab(_), do: "overview"

  defp init_socket(socket, tab) do
    if connected?(socket) do
      WA.Core.Telemetry.subscribe()
      WA.Core.LogRing.subscribe()
      Process.send_after(self(), :tick, 1000)
      Process.send_after(self(), :flush_traffic, @traffic_flush_ms)
    end

    logs = WA.Core.LogRing.recent(200) |> Enum.reverse()

    groups = list_groups()
    accounts = list_accounts()
    media_blobs = WA.Features.Media.list()

    socket
    |> assign(:page_title, "PrivWa")
    |> assign(:nav, @nav)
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
    |> assign(:account_status, "all")
    |> assign(:selected_account, nil)
    |> assign(:selected_group, nil)
    |> assign(:queues, queue_sizes(accounts))
    |> assign(:history, WA.Core.Telemetry.history())
    |> assign(:media_blobs, media_blobs)
    |> assign(:media_count, WA.Features.Media.count())
    |> assign(:media_query, "")
    |> assign(:visible_media, filter_media(media_blobs, ""))
    |> assign(:public_host, public_host())
    |> assign(:reg_base_url, registration_base_url())
    |> assign(:sys, WA.Core.SysInfo.snapshot())
    |> assign(:noise_ca, WA.Core.Crypto.root_public_hex())
    |> assign(:reg_pub, WA.Core.Crypto.registration_public_hex())
    |> assign(:webhook_url, WA.Features.Webhook.url())
    |> assign(:approve_code, %{})
    |> assign(:toast, nil)
    |> assign(:confirm, nil)
    |> put_private(:pending_traffic, [])
    |> assign(:traffic, @traffic_limit |> WA.Core.Telemetry.recent() |> Enum.reverse())
    |> assign(:traffic_query, "")
    |> assign(:traffic_dir, "all")
    |> assign(:traffic_type, "all")
    |> assign(:traffic_paused, false)
    |> assign(:traffic_held, false)
    |> assign(:traffic_new, 0)
    |> assign(:stanza, nil)
    |> assign(:last_sys_refresh, System.monotonic_time(:millisecond))
    |> assign(:last_lists_refresh, System.monotonic_time(:millisecond))
    |> assign(:logs, logs)
    |> assign(:log_query, "")
    |> assign(:log_level, "all")
    |> assign(:log_paused, false)
    |> assign(:visible_logs, filter_logs(logs, "", "all"))
  end

  defp list_groups, do: WA.Features.Groups.list_all() |> Enum.sort_by(& &1["creation"])
  defp list_accounts, do: WA.Core.Accounts.list_accounts() |> Enum.sort_by(& &1.phone)

  defp queue_sizes(accounts) do
    for a <- accounts, d <- a.devices, into: %{} do
      {d["jid"], WA.Core.Store.queue_size(d["jid"])}
    end
  end

  defp displayed_summary(summary) do
    Map.take(summary, [
      :active_connections,
      :rx_total,
      :tx_total,
      :msg_total,
      :msg_per_sec,
      :codec_p50_us,
      :codec_p95_us,
      :codec_errors,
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

  def render(assigns) do
    ~H"""
    <div class="min-h-screen pw-text antialiased lg:flex">
      <aside
        id="sidebar"
        class="pw-sidebar lg:w-56 shrink-0 border-b lg:border-b-0 lg:border-r sticky top-0 lg:h-screen flex flex-col z-30"
      >
        <div class="flex items-center justify-between px-5 h-14 lg:h-auto lg:pt-6 lg:pb-5 shrink-0">
          <.link
            patch={~p"/"}
            class="flex items-center gap-2.5 text-xl font-semibold tracking-tight"
          >
            <.logo class="h-6 w-auto" /> PrivWa
          </.link>
          <button
            type="button"
            id="menu-button"
            aria-controls="menu"
            aria-expanded="false"
            aria-label="Menu"
            phx-click={
              JS.toggle_class("pw-menu-open", to: "#menu")
              |> JS.toggle_attribute({"aria-expanded", "true", "false"})
            }
            class="pw-icon-btn lg:hidden -mr-2 relative"
          >
            <span class="size-5"><.nav_icon name="menu" /></span>
            <span :if={nav_badge(assigns, "pairings")} class="pw-menu-dot"></span>
          </button>
        </div>

        <div id="menu" class="pw-menu">
          <nav class="px-3 pb-4 space-y-5" aria-label="Main">
            <div :for={{group, items} <- @nav}>
              <div class="px-3 pb-1 text-xs pw-dim-text">{group}</div>
              <.link
                :for={{id, label} <- items}
                patch={~p"/?tab=#{id}"}
                aria-current={@tab == id && "page"}
                class="pw-nav-item"
              >
                <span class="size-4 shrink-0"><.nav_icon name={id} /></span>
                <span>{label}</span>
                <span :if={n = nav_badge(assigns, id)} class="ml-auto pw-badge">{n}</span>
              </.link>
            </div>
          </nav>
          <div class="mt-auto px-3 py-4">
            <.link href={~p"/logout"} method="delete" class="pw-nav-item">
              <span class="size-4 shrink-0"><.nav_icon name="logout" /></span> Sign out
            </.link>
          </div>
        </div>
      </aside>

      <div class="flex-1 min-w-0">
        <main class="px-5 sm:px-8 pt-6 pb-10 max-w-[1400px] mx-auto">
          <h1 class="text-2xl font-semibold tracking-tight mb-6">{tab_title(@tab)}</h1>
          <div id={"pw-panel-#{@tab}"}>
            <%= case @tab do %>
              <% "overview" -> %>
                <Dashboard.Overview.panel {assigns} />
              <% "accounts" -> %>
                <Dashboard.Accounts.panel {assigns} />
              <% "system" -> %>
                <PrivWaWeb.Dashboard.System.panel {assigns} />
              <% "groups" -> %>
                <Dashboard.Groups.panel {assigns} />
              <% "pairings" -> %>
                <Dashboard.Pairings.panel {assigns} />
              <% "media" -> %>
                <Dashboard.Media.panel {assigns} />
              <% "traffic" -> %>
                <Dashboard.Traffic.panel {assigns} />
              <% "console" -> %>
                <Dashboard.Console.panel {assigns} />
              <% "apk" -> %>
                <Dashboard.ClientSetup.panel {assigns} />
              <% _ -> %>
                <Dashboard.Tools.panel {assigns} />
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
        <div
          class="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          phx-window-keydown="cancel_confirm"
          phx-key="escape"
          phx-remove={JS.pop_focus()}
        >
          <.focus_wrap
            id="confirm-dialog"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="confirm-title"
            aria-describedby="confirm-message"
            class="pw-modal rounded-xl max-w-md w-full p-6"
          >
            <h2 id="confirm-title" class="text-lg font-semibold">{@confirm.title}</h2>
            <p id="confirm-message" class="text-sm pw-muted-text mt-2 mb-6 leading-relaxed">
              {@confirm.message}
            </p>
            <div class="flex justify-end gap-3">
              <button phx-click="cancel_confirm" class="pw-btn-ghost">Cancel</button>
              <button phx-click="confirm_action" class="pw-btn-solid-danger">{@confirm.label}</button>
            </div>
          </.focus_wrap>
        </div>
      <% end %>
    </div>
    """
  end

  ## ── Events ───────────────────────────────────────────────────────────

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

  def handle_event("search_traffic", %{"q" => q}, socket),
    do: {:noreply, assign(socket, :traffic_query, String.trim(q))}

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

  def handle_event("ask_delete_media", %{"path" => path}, socket) do
    {:noreply,
     assign(socket, :confirm, %{
       title: "Delete this file?",
       message: "People who have not downloaded #{path} yet will not be able to open it.",
       label: "Delete file",
       action: {:delete_media, path}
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

      {:delete_media, path} ->
        WA.Features.Media.delete(path)

        {:noreply,
         socket |> assign(:confirm, nil) |> refresh_lists() |> toast(:info, "Deleted file")}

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
          socket |> toast(:error, approve_error(reason))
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

  def handle_event("toggle_traffic_pause", _, socket) do
    {:noreply,
     socket |> assign(:traffic_paused, !socket.assigns.traffic_paused) |> flush_traffic()}
  end

  # Sent while the pointer is over the list, so rows do not move under it.
  def handle_event("hold_traffic", %{"held" => held}, socket),
    do: {:noreply, socket |> assign(:traffic_held, held == true) |> flush_traffic()}

  def handle_event("open_stanza", %{"seq" => seq}, socket) do
    stanza = Enum.find(socket.assigns.traffic, &(to_string(&1.seq) == seq))
    {:noreply, assign(socket, :stanza, stanza)}
  end

  def handle_event("close_stanza", _, socket), do: {:noreply, assign(socket, :stanza, nil)}

  def handle_event("search_logs", %{"q" => q}, socket) do
    q = to_string(q)

    {:noreply,
     socket
     |> assign(:log_query, q)
     |> assign(:visible_logs, filter_logs(socket.assigns.logs, q, socket.assigns.log_level))}
  end

  def handle_event("toggle_log_pause", _, socket),
    do: {:noreply, assign(socket, :log_paused, !socket.assigns.log_paused)}

  def handle_event("clear_logs", _, socket) do
    WA.Core.LogRing.clear()
    {:noreply, socket |> assign(:logs, []) |> assign(:visible_logs, [])}
  end

  def handle_event("clear_traffic", _, socket) do
    {:noreply,
     socket
     |> put_private(:pending_traffic, [])
     |> assign(traffic: [], traffic_new: 0, stanza: nil)}
  end

  defp approve_error(reason) when reason in [:primary_device_exists, :primary_approval_required],
    do: "This account has its own phone. Approve the link there."

  defp approve_error(:already_approved), do: "This request is already approved."
  defp approve_error(:unknown_ref), do: "This request expired. Ask for a new code in the browser."

  defp approve_error(_),
    do: "That code did not work. Check it, or ask for a new one in the browser."

  ## ── Info handlers ────────────────────────────────────────────────────

  # Stanzas can arrive faster than a page can draw them, so they are collected
  # here and drawn together by :flush_traffic.
  def handle_info({:stanza, entry}, socket) do
    pending = Enum.take([entry | socket.private.pending_traffic], @traffic_limit)
    {:noreply, put_private(socket, :pending_traffic, pending)}
  end

  def handle_info(:flush_traffic, socket) do
    Process.send_after(self(), :flush_traffic, @traffic_flush_ms)
    {:noreply, flush_traffic(socket)}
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
      |> assign(:history, WA.Core.Telemetry.history())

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
    accounts = list_accounts()
    groups = list_groups()

    media_blobs =
      if socket.assigns.tab == "media",
        do: WA.Features.Media.list(),
        else: socket.assigns.media_blobs

    socket
    |> assign(:summary, displayed_summary(WA.Core.Telemetry.summary()))
    |> assign(:connected, WA.Core.Telemetry.connected_jids())
    |> assign(:accounts, accounts)
    |> assign(:queues, queue_sizes(accounts))
    |> assign(:groups, groups)
    |> assign(:visible_groups, filter_groups(groups, socket.assigns.group_query))
    |> assign(:visible_accounts, filter_accounts(accounts, socket.assigns.account_query))
    |> assign(:mobile_regs, WA.Features.MobileRegistration.list_pending())
    |> assign(:pairings, WA.Features.Pairing.list_pending())
    |> assign(:media_blobs, media_blobs)
    |> assign(:visible_media, filter_media(media_blobs, socket.assigns.media_query))
    |> assign(:media_count, WA.Features.Media.count())
    |> assign(:public_host, public_host())
    |> assign(:reg_base_url, registration_base_url())
    |> assign(:last_lists_refresh, now)
  end

  defp refresh_sys(socket, now \\ nil) do
    now = now || System.monotonic_time(:millisecond)
    # top_procs walks every BEAM process — only compute it on the System tab.
    snapshot = WA.Core.SysInfo.snapshot(top_procs: socket.assigns.tab == "system")
    socket |> assign(:sys, snapshot) |> assign(:last_sys_refresh, now)
  end

  defp flush_traffic(socket) do
    pending = socket.private.pending_traffic

    cond do
      socket.assigns.traffic_paused or socket.assigns.traffic_held ->
        assign(socket, :traffic_new, length(pending))

      pending == [] ->
        socket

      true ->
        traffic =
          (pending ++ socket.assigns.traffic)
          |> Enum.uniq_by(& &1.seq)
          |> Enum.take(@traffic_limit)

        socket
        |> put_private(:pending_traffic, [])
        |> assign(traffic: traffic, traffic_new: 0)
    end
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

  defp put_log_level(socket, level) do
    level = if level in ["info", "warning", "error"], do: level, else: "all"

    socket
    |> assign(:log_level, level)
    |> assign(:visible_logs, filter_logs(socket.assigns.logs, socket.assigns.log_query, level))
  end

  defp filter_logs(logs, q, level) do
    q = String.downcase(String.trim(to_string(q)))

    Enum.filter(logs, fn l ->
      level_ok = level == "all" or Atom.to_string(l.level) == level
      q_ok = q == "" or String.contains?(String.downcase(l.message), q)
      level_ok and q_ok
    end)
  end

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

  # Only things waiting on an operator get a badge.
  defp nav_badge(assigns, "pairings") do
    codes = Enum.count(assigns.pairings, &(pairing_step(&1, assigns.accounts) == :enter_code))
    positive(codes + length(assigns.mobile_regs))
  end

  defp nav_badge(assigns, "console"),
    do: assigns.logs |> Enum.count(&(&1.level == :error)) |> positive()

  defp nav_badge(_, _), do: nil

  defp positive(0), do: nil
  defp positive(n), do: n

  defp tab_title(tab),
    do: Enum.find_value(@tabs, tab, fn {id, label} -> if id == tab, do: label end)

  defp toast_class(:info),
    do: "pw-toast pw-toast-info flex items-center gap-3 rounded-xl px-4 py-3 text-xs"

  defp toast_class(:error),
    do: "pw-toast pw-toast-error flex items-center gap-3 rounded-xl px-4 py-3 text-xs"
end
