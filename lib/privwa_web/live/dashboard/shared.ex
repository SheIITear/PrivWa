defmodule PrivWaWeb.Dashboard.Shared do
  @moduledoc "Icons, small components and formatting used by every dashboard page."
  use PrivWaWeb, :html

  attr :label, :string, required: true
  attr :value, :any, required: true
  attr :mono, :boolean, default: false

  def kv(assigns) do
    ~H"""
    <div class="flex items-baseline justify-between gap-4 py-2 text-sm">
      <dt class="pw-muted-text shrink-0">{@label}</dt>
      <dd class={["text-right break-all tabular-nums", @mono && "pw-font-mono text-xs"]}>{@value}</dd>
    </div>
    """
  end

  @doc "A literal value (key, URL, JID) with a copy button."
  attr :label, :string, required: true
  attr :value, :string, required: true

  def copy_row(assigns) do
    ~H"""
    <div class="flex items-center justify-between gap-4 py-2.5">
      <div class="min-w-0">
        <div class="text-xs pw-muted-text">{@label}</div>
        <div class="pw-font-mono text-xs mt-1 break-all">{@value}</div>
      </div>
      <.copy_button value={@value} label={"Copy #{@label}"} />
    </div>
    """
  end

  attr :value, :string, required: true
  attr :label, :string, required: true, doc: "read by screen readers"
  attr :class, :string, default: "pw-btn-ghost pw-btn-sm shrink-0"

  def copy_button(assigns) do
    ~H"""
    <button type="button" data-copy={@value} aria-label={@label} class={@class}>
      <span data-copy-label>Copy</span>
    </button>
    """
  end

  attr :id, :string, required: true
  attr :event, :string, required: true
  attr :value, :string, required: true
  attr :placeholder, :string, required: true
  attr :label, :string, required: true, doc: "read by screen readers"

  def search_input(assigns) do
    ~H"""
    <form
      id={@id}
      phx-change={@event}
      phx-submit={@event}
      class="flex-1 min-w-[220px] max-w-md relative"
    >
      <span class="absolute left-3.5 top-1/2 -translate-y-1/2 size-4 pw-dim-text pointer-events-none"><.nav_icon name="search" /></span>
      <input
        type="search"
        name="q"
        value={@value}
        phx-debounce="150"
        autocomplete="off"
        aria-label={@label}
        placeholder={@placeholder}
        class="w-full pw-input pl-10 pr-4 py-2 text-sm"
      />
    </form>
    """
  end

  @doc "One option in a row of filters. The active filter is part of the URL."
  attr :patch, :string, required: true
  attr :active, :boolean, required: true
  attr :count, :integer, default: nil
  slot :inner_block, required: true

  def filter_link(assigns) do
    ~H"""
    <.link patch={@patch} aria-current={@active && "true"} class="pw-filter">
      {render_slot(@inner_block)}
      <span :if={@count} class="tabular-nums pw-muted-text">{@count}</span>
    </.link>
    """
  end

  slot :inner_block, required: true

  def empty(assigns) do
    ~H"""
    <p class="py-16 text-center text-sm pw-muted-text">{render_slot(@inner_block)}</p>
    """
  end

  @doc "The panel that opens beside a list. On small screens it replaces the list."
  attr :id, :string, required: true
  attr :title, :string, required: true
  attr :close, :any, required: true, doc: "a patch URL, or a JS command"
  slot :inner_block, required: true

  def detail(assigns) do
    ~H"""
    <section id={@id} aria-labelledby={"#{@id}-title"} class="pw-panel pw-detail rounded-xl p-5">
      <div class="flex items-center justify-between gap-3">
        <h2 id={"#{@id}-title"} class="text-lg font-semibold tabular-nums min-w-0 break-words">
          {@title}
        </h2>
        <.link :if={is_binary(@close)} patch={@close} aria-label="Close" class="pw-icon-btn -mr-2">
          <span class="size-4"><.nav_icon name="close" /></span>
        </.link>
        <button
          :if={not is_binary(@close)}
          type="button"
          phx-click={@close}
          aria-label="Close"
          class="pw-icon-btn -mr-2"
        >
          <span class="size-4"><.nav_icon name="close" /></span>
        </button>
      </div>
      {render_slot(@inner_block)}
    </section>
    """
  end

  @doc "Inline SVG icon, so no icon build step is needed."
  attr :name, :string, required: true

  def nav_icon(assigns) do
    assigns = assign(assigns, :paths, Phoenix.HTML.raw(icon_paths(assigns.name)))

    ~H"""
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.7"
      stroke-linecap="round"
      stroke-linejoin="round"
      class="w-full h-full"
      aria-hidden="true"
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

  defp icon_paths("apk"),
    do:
      ~s(<rect x="5" y="2" width="14" height="20" rx="2.5"/><path d="M12 6v7m0 0l-3-3m3 3l3-3M9 18h6"/>)

  defp icon_paths("system"),
    do:
      ~s(<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>)

  defp icon_paths("logout"),
    do: ~s(<path d="M10 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h5M15 8l4 4-4 4M19 12H9"/>)

  defp icon_paths("menu"), do: ~s(<path d="M4 7h16M4 12h16M4 17h16"/>)

  defp icon_paths("more"),
    do:
      ~s(<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>)

  defp icon_paths("in"), do: ~s(<path d="M12 5v14M6 13l6 6 6-6"/>)
  defp icon_paths("out"), do: ~s(<path d="M12 19V5M6 11l6-6 6 6"/>)
  defp icon_paths("close"), do: ~s(<path d="M6 6l12 12M18 6L6 18"/>)

  defp icon_paths("alert"),
    do:
      ~s(<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/>)

  defp icon_paths("search"), do: ~s(<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>)
  defp icon_paths("chevron"), do: ~s(<path d="M9 6l6 6-6 6"/>)

  defp icon_paths(_),
    do:
      ~s(<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1L7 17M17 7l2.1-2.1"/>)

  ## ── Formatting ───────────────────────────────────────────────────────

  def mb(bytes) when is_integer(bytes), do: Float.round(bytes / 1_048_576, 1)
  def mb(_), do: 0.0

  @doc "Formats a rate given in KB/s."
  def fmt_rate(kb) when kb >= 1024, do: "#{Float.round(kb / 1024, 1)} MB/s"
  def fmt_rate(kb), do: "#{Float.round(kb * 1.0, 1)} KB/s"

  def fmt_bytes(n) when n >= 1_048_576, do: "#{mb(n)} MB"
  def fmt_bytes(n) when n >= 1024, do: "#{Float.round(n / 1024, 1)} KB"
  def fmt_bytes(n), do: "#{n} B"

  @doc "`15551234567:2@s.whatsapp.net` as `+15551234567`. Other JIDs are returned unchanged."
  def number(jid) when is_binary(jid) do
    case Regex.run(~r/^(\d+)(?::\d+)?@s\.whatsapp\.net$/, jid) do
      [_, digits] -> "+" <> digits
      _ -> jid
    end
  end

  def number(_), do: "Not logged in"

  def fmt_num(nil), do: "n/a"
  def fmt_num(v) when is_float(v), do: :erlang.float_to_binary(v, decimals: 2)
  def fmt_num(v), do: to_string(v)

  def fmt_uptime(ms) when is_integer(ms) and ms >= 0 do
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

  def fmt_uptime(_), do: "n/a"

  @doc "Percentage of host memory in use, or nil when the host does not report it."
  def host_used_pct(%{os_mem_total: total, os_mem_available: avail})
      when is_integer(total) and is_integer(avail) and total > 0 do
    round((total - avail) / total * 100)
  end

  def host_used_pct(_), do: nil

  @doc "Readable device name: the phone's system, or the browser it was linked from."
  def device_name(%{"index" => 0} = device) do
    case device["platform"] do
      "ios" -> "iPhone"
      "android" -> "Android phone"
      _ -> "Phone"
    end
  end

  def device_name(device) do
    case device["platform"] do
      name when is_binary(name) and name != "" -> name
      _ -> "Linked device #{device["index"]}"
    end
  end

  @doc """
  What a pending pairing needs next:

    * `:enter_code` — no real phone exists, so an operator approves it here
    * `:on_phone` — the account's own phone has to approve it
    * `:finishing` — approved, the browser is completing the link
  """
  def pairing_step(%{status: status}, _accounts) when status in [:approved, :paired],
    do: :finishing

  def pairing_step(%{mode: :primary}, _accounts), do: :on_phone

  def pairing_step(pairing, accounts) do
    has_phone? =
      Enum.any?(accounts, fn a ->
        a.phone == pairing.phone and Enum.any?(a.devices, &(&1["index"] == 0))
      end)

    if has_phone?, do: :on_phone, else: :enter_code
  end
end
