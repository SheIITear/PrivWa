defmodule PrivWaWeb.Dashboard.Accounts do
  @moduledoc "Accounts page: a filterable list, with one account's devices and actions beside it."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  @page_size 100

  def panel(assigns) do
    connected = MapSet.new(assigns.connected)
    rows = Enum.map(assigns.visible_accounts, &row(&1, connected, assigns.queues))
    shown = Enum.filter(rows, &matches_status?(&1, assigns.account_status))

    selected =
      Enum.find(assigns.accounts, &(to_string(&1.lid_user) == assigns.selected_account))

    assigns =
      assign(assigns,
        rows: Enum.take(shown, @page_size),
        shown_count: length(shown),
        filters: [
          {"all", "All", length(rows)},
          {"online", "Online", Enum.count(rows, &(&1.online > 0))},
          {"queued", "Messages waiting", Enum.count(rows, &(&1.queued > 0))}
        ],
        selected: selected && row(selected, connected, assigns.queues)
      )

    ~H"""
    <div class={@selected && "pw-split"}>
      <div class={["space-y-4", @selected && "hidden lg:block"]}>
        <div class="flex flex-wrap items-center gap-3">
          <.search_input
            id="account-search"
            event="search_accounts"
            value={@account_query}
            label="Search accounts"
            placeholder="Search number, JID or device"
          />
          <nav class="flex gap-1" aria-label="Filter accounts">
            <.filter_link
              :for={{id, label, count} <- @filters}
              patch={~p"/?#{[tab: "accounts", status: id]}"}
              active={@account_status == id}
              count={count}
            >
              {label}
            </.filter_link>
          </nav>
        </div>

        <.empty :if={@rows == []}>
          {if @accounts == [],
            do: "No accounts yet. They appear here when a phone registers.",
            else: "No accounts match."}
        </.empty>

        <div :if={@rows != []} class="pw-panel rounded-xl overflow-hidden">
          <div class="pw-account-row text-xs pw-muted-text py-2.5" aria-hidden="true">
            <span>Number</span>
            <span class="pw-col-wide">Phone</span>
            <span class="pw-col-wide">Linked devices</span>
            <span>Status</span>
            <span></span>
          </div>
          <ul class="border-t pw-border pw-divide">
            <li :for={a <- @rows}>
              <.link
                patch={~p"/?#{[tab: "accounts", status: @account_status, account: a.id]}"}
                aria-current={@selected && @selected.id == a.id && "true"}
                class="pw-row pw-account-row py-3 text-sm"
              >
                <span class="font-medium tabular-nums">+{a.phone}</span>
                <span class="pw-col-wide pw-muted-text">{a.phone_name}</span>
                <span class="pw-col-wide pw-muted-text tabular-nums">{a.linked}</span>
                <span class="max-sm:text-right">
                  <.status online={a.online > 0} />
                  <span :if={a.queued > 0} class="block text-xs pw-warn-text mt-0.5">
                    {waiting(a.queued)}
                  </span>
                </span>
                <span class="size-4 pw-dim-text"><.nav_icon name="chevron" /></span>
              </.link>
            </li>
          </ul>
        </div>
        <p :if={@shown_count > length(@rows)} class="text-sm pw-muted-text">
          Showing the first {length(@rows)} of {@shown_count}. Search to narrow the list.
        </p>
      </div>

      <.account_detail :if={@selected} account={@selected} status={@account_status} />
    </div>
    """
  end

  defp account_detail(assigns) do
    ~H"""
    <.detail
      id={"account-#{@account.id}"}
      title={"+" <> @account.phone}
      close={~p"/?#{[tab: "accounts", status: @status]}"}
    >
      <h3 class="text-sm font-semibold mt-5">Devices</h3>
      <p :if={@account.devices == []} class="text-sm pw-muted-text mt-2">No devices.</p>
      <ul class="pw-divide">
        <li :for={d <- @account.devices} class="py-3 flex items-center gap-3">
          <div class="flex-1 min-w-0">
            <div class={["flex items-center gap-2 text-sm", not d.online? && "pw-muted-text"]}>
              <span class={["pw-dot shrink-0", d.online? && "pw-dot-on"]}></span>
              <span class="min-w-0 break-words">{d.name}</span>
              <span class="sr-only">{if d.online?, do: "online", else: "offline"}</span>
            </div>
            <div class="pw-font-mono text-xs pw-muted-text mt-1 break-all">{d.jid}</div>
            <div :if={d.queued > 0} class="text-xs pw-warn-text mt-1">{waiting(d.queued)}</div>
          </div>
          <.device_menu :if={d.online? or d.queued > 0 or not d.phone?} device={d} />
        </li>
      </ul>

      <div class="border-t pw-border pt-1">
        <.copy_row label="LID" value={"#{@account.id}@lid"} />
      </div>

      <button
        phx-click={JS.push_focus() |> JS.push("ask_delete_account")}
        phx-value-phone={@account.phone}
        phx-value-companions={@account.linked}
        class="pw-btn-danger w-full mt-3"
      >
        Delete account
      </button>
    </.detail>
    """
  end

  # A <details> element, so it opens without a server round trip. ignore_attributes
  # keeps it open when the page refreshes underneath it.
  defp device_menu(assigns) do
    assigns = assign(assigns, :close, JS.remove_attribute("open", to: {:closest, "details"}))

    ~H"""
    <details
      id={"device-menu-#{@device.jid}"}
      class="pw-actions"
      phx-mounted={JS.ignore_attributes("open")}
      phx-click-away={JS.remove_attribute("open")}
      phx-window-keydown={JS.remove_attribute("open")}
      phx-key="escape"
    >
      <summary class="pw-icon-btn" aria-label={"Actions for #{@device.name}"}>
        <span class="size-4"><.nav_icon name="more" /></span>
      </summary>
      <div class="pw-actions-list">
        <button
          :if={@device.queued > 0}
          phx-click={@close |> JS.push("clear_queue")}
          phx-value-jid={@device.jid}
        >
          Clear waiting messages
        </button>
        <button
          :if={@device.online?}
          phx-click={@close |> JS.push("kick_session")}
          phx-value-jid={@device.jid}
        >
          Disconnect
        </button>
        <button
          :if={not @device.phone?}
          phx-click={@close |> JS.push("ask_delete_device")}
          phx-value-jid={@device.jid}
          class="pw-danger-text"
        >
          Unlink device
        </button>
      </div>
    </details>
    """
  end

  defp status(assigns) do
    ~H"""
    <span class={["inline-flex items-center gap-2 text-sm shrink-0", not @online && "pw-muted-text"]}>
      <span class={["pw-dot", @online && "pw-dot-on"]}></span>{if @online,
        do: "Online",
        else: "Offline"}
    </span>
    """
  end

  defp waiting(1), do: "1 message waiting"
  defp waiting(n), do: "#{n} messages waiting"

  defp matches_status?(row, "online"), do: row.online > 0
  defp matches_status?(row, "queued"), do: row.queued > 0
  defp matches_status?(_row, _all), do: true

  defp row(account, connected, queues) do
    devices =
      account.devices
      |> Enum.sort_by(& &1["index"])
      |> Enum.map(fn d ->
        %{
          jid: d["jid"],
          name: device_name(d),
          phone?: d["index"] == 0,
          online?: MapSet.member?(connected, d["jid"]),
          queued: Map.get(queues, d["jid"], 0)
        }
      end)

    phone = Enum.find(devices, & &1.phone?)

    %{
      id: to_string(account.lid_user),
      phone: account.phone,
      phone_name: if(phone, do: phone.name, else: "No phone"),
      linked: Enum.count(devices, &(not &1.phone?)),
      online: Enum.count(devices, & &1.online?),
      queued: devices |> Enum.map(& &1.queued) |> Enum.sum(),
      devices: devices
    }
  end
end
