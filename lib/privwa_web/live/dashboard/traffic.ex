defmodule PrivWaWeb.Dashboard.Traffic do
  @moduledoc """
  Live traffic page: the stanzas passing through the server, newest first. Rows can
  be filtered, and opening one shows the whole stanza.
  """
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  # Limits for the opened stanza, so one huge stanza cannot freeze the page.
  @max_children 40
  @max_depth 10
  @max_text 300

  def panel(assigns) do
    found = Enum.filter(assigns.traffic, &matches?(&1, assigns.traffic_query))
    in_direction = Enum.filter(found, &direction?(&1, assigns.traffic_dir))

    assigns =
      assign(assigns,
        directions: [
          {"all", "All", length(found)},
          {"in", "Received", Enum.count(found, &(&1.dir == :in))},
          {"out", "Sent", Enum.count(found, &(&1.dir == :out))}
        ],
        types: types(in_direction, assigns.traffic_type),
        rows:
          Enum.filter(
            in_direction,
            &(assigns.traffic_type == "all" or &1.tag == assigns.traffic_type)
          )
      )

    ~H"""
    <div class={@stanza && "pw-split-wide"}>
      <div class={["pw-fill space-y-4 min-w-0", @stanza && "max-xl:hidden"]}>
        <div class="flex flex-wrap items-center gap-3">
          <.search_input
            id="traffic-search"
            event="search_traffic"
            value={@traffic_query}
            label="Search traffic"
            placeholder="Search number, JID or stanza ID"
          />
          <nav class="flex gap-1" aria-label="Filter by direction">
            <.filter_link
              :for={{id, label, count} <- @directions}
              patch={~p"/?#{[tab: "traffic", dir: id, type: @traffic_type]}"}
              active={@traffic_dir == id}
              count={count}
            >
              {label}
            </.filter_link>
          </nav>
          <div class="flex items-center gap-2 ml-auto">
            <span class="text-sm pw-muted-text tabular-nums mr-2" role="status">{state(assigns)}</span>
            <button phx-click="toggle_traffic_pause" class="pw-btn-ghost w-24">
              {if @traffic_paused, do: "Resume", else: "Pause"}
            </button>
            <button phx-click="clear_traffic" class="pw-btn-ghost">Clear</button>
          </div>
        </div>

        <nav :if={@types != []} class="flex flex-wrap gap-1" aria-label="Filter by stanza type">
          <.filter_link
            patch={~p"/?#{[tab: "traffic", dir: @traffic_dir, type: "all"]}"}
            active={@traffic_type == "all"}
          >
            All types
          </.filter_link>
          <.filter_link
            :for={{type, count} <- @types}
            patch={~p"/?#{[tab: "traffic", dir: @traffic_dir, type: type]}"}
            active={@traffic_type == type}
            count={count}
          >
            {type}
          </.filter_link>
        </nav>

        <div class="pw-panel pw-fill-rest rounded-xl overflow-hidden flex flex-col">
          <div class="pw-traffic-row max-sm:hidden text-xs pw-muted-text py-2.5" aria-hidden="true">
            <span>Time</span>
            <span>Direction</span>
            <span>Stanza</span>
            <span>Account</span>
            <span class="pw-col-size text-right">Size</span>
          </div>
          <div
            id="traffic"
            phx-hook="HoldOnHover"
            class="border-t pw-border pw-divide overflow-y-auto h-[65vh] lg:h-auto lg:flex-1"
          >
            <.empty :if={@rows == []}>
              {if @traffic == [], do: "Waiting for traffic.", else: "Nothing matches these filters."}
            </.empty>
            <button
              :for={e <- @rows}
              :key={e.seq}
              id={"traffic-#{e.seq}"}
              type="button"
              phx-click="open_stanza"
              phx-value-seq={e.seq}
              aria-current={@stanza && @stanza.seq == e.seq && "true"}
              class="pw-row pw-traffic-row w-full text-left py-2 text-sm"
            >
              <span class="pw-font-mono text-xs pw-muted-text">{String.slice(time(e), 0, 8)}<span class="max-sm:hidden">{String.slice(
                time(e),
                8,
                4
              )}</span></span>
              <.direction dir={e.dir} />
              <span class="min-w-0 truncate">
                <span class="font-medium">{e.tag || "unknown"}</span>
                <span class="pw-muted-text ml-1.5">{about(e)}</span>
              </span>
              <span class="min-w-0 truncate tabular-nums pw-muted-text">{number(e[:jid])}</span>
              <span class="pw-col-size text-right text-xs tabular-nums pw-muted-text">
                {fmt_bytes(e[:bytes] || 0)}
              </span>
              <span class="pw-col-wide size-4 pw-dim-text"><.nav_icon name="chevron" /></span>
            </button>
          </div>
        </div>
      </div>

      <.stanza_detail :if={@stanza} stanza={@stanza} />
    </div>
    """
  end

  defp stanza_detail(assigns) do
    lines = lines(assigns.stanza[:node], 0)
    assigns = assign(assigns, lines: lines, text: Enum.map_join(lines, "\n", &line_text/1))

    ~H"""
    <.detail id="stanza" title={@stanza.tag || "unknown"} close={JS.push("close_stanza")}>
      <dl class="pw-divide mt-3">
        <.kv label="Direction" value={if @stanza.dir == :in, do: "Received", else: "Sent"} />
        <.kv label="Account" value={number(@stanza[:jid])} />
        <.kv :if={@stanza[:jid]} label="JID" value={@stanza[:jid]} mono />
        <.kv label="Time (UTC)" value={time(@stanza)} mono />
        <.kv label="Size" value={fmt_bytes(@stanza[:bytes] || 0)} />
        <.kv :if={(@stanza[:codec_us] || 0) > 0} label="Codec time" value={"#{@stanza.codec_us} µs"} />
      </dl>
      <div class="flex items-center justify-between mt-5 mb-2">
        <h3 class="text-sm font-semibold">Contents</h3>
        <.copy_button value={@text} label="Copy stanza" />
      </div>
      <div class="pw-code pw-font-mono text-xs leading-relaxed overflow-x-auto rounded-lg p-4">
        <div
          :for={line <- @lines}
          class="whitespace-nowrap"
          style={"padding-left: #{line.depth * 1.25}rem"}
        >
          <.line line={line} />
        </div>
      </div>
    </.detail>
    """
  end

  defp line(%{line: %{kind: :open}} = assigns) do
    ~H"""
    <span class="pw-dim-text">&lt;</span><span class="pw-code-tag">{@line.tag}</span><span
      :for={{k, v} <- @line.attrs}
      class="ml-[1ch]"
    ><span class="pw-muted-text">{k}</span><span class="pw-dim-text">=</span>"{v}"</span><span class="pw-dim-text">{@line.ending}</span>
    """
  end

  defp line(assigns) do
    ~H"""
    <span class={if @line.kind == :close, do: "pw-dim-text", else: "pw-muted-text"}>{@line.text}</span>
    """
  end

  defp direction(assigns) do
    ~H"""
    <span class="flex items-center gap-1.5 text-xs">
      <span class={["size-3.5", if(@dir == :in, do: "pw-rx-text", else: "pw-tx-text")]}>
        <.nav_icon name={if @dir == :in, do: "in", else: "out"} />
      </span>
      <span class="max-sm:sr-only">{if @dir == :in, do: "Received", else: "Sent"}</span>
    </span>
    """
  end

  defp state(%{traffic_paused: false, traffic_held: false}), do: "Live"

  defp state(assigns) do
    word = if assigns.traffic_paused, do: "Paused", else: "Held"
    if assigns.traffic_new > 0, do: "#{word}, #{assigns.traffic_new} new", else: word
  end

  ## ── Filters ──────────────────────────────────────────────────────────

  # Alphabetical, so the filters do not move around as counts change. The active
  # type stays listed even when the last stanza of that type has scrolled away.
  defp types(entries, active) do
    counts = Enum.frequencies_by(entries, & &1.tag)
    counts = if active == "all", do: counts, else: Map.put_new(counts, active, 0)
    counts |> Map.delete(nil) |> Enum.sort()
  end

  defp direction?(_entry, "all"), do: true
  defp direction?(entry, dir), do: Atom.to_string(entry.dir) == dir

  defp matches?(_entry, ""), do: true

  defp matches?(entry, query) do
    attrs = attrs(entry[:node])
    needle = query |> String.downcase() |> String.trim_leading("+")

    [entry[:jid] | Enum.map(attrs, &elem(&1, 1))]
    |> Enum.any?(&(is_binary(&1) and String.contains?(String.downcase(&1), needle)))
  end

  ## ── Stanza text ──────────────────────────────────────────────────────

  # What the stanza is about: its type or namespace, else its first child.
  defp about(entry) do
    case {entry[:type], entry[:node]} do
      {type, _} when is_binary(type) and type not in ["", "get", "set", "result"] -> type
      {_, %{"attrs" => %{"xmlns" => xmlns}}} -> xmlns
      {_, %{"children" => [%{"tag" => tag} | _]}} -> tag
      {type, _} -> type
    end
  end

  # The timestamp is ISO 8601 in UTC, so the time starts after "YYYY-MM-DDT".
  defp time(%{timestamp: <<_date::binary-size(11), time::binary-size(12), _::binary>>}), do: time
  defp time(_), do: ""

  # Flattens a stanza into the lines of an XML-like view.
  defp lines(%{"tag" => tag} = node, depth) do
    body = body(node, depth + 1)
    open = %{kind: :open, depth: depth, tag: tag, attrs: attrs(node), ending: ">"}

    if body == [],
      do: [%{open | ending: "/>"}],
      else: [open | body] ++ [%{kind: :close, depth: depth, text: "</#{tag}>"}]
  end

  defp lines(_, depth), do: [note(depth, "No contents recorded")]

  defp body(%{"children" => [_ | _]}, depth) when depth > @max_depth, do: [note(depth, "…")]

  defp body(%{"children" => [_ | _] = children}, depth) do
    {shown, hidden} = Enum.split(children, @max_children)
    more = if hidden == [], do: [], else: [note(depth, "… #{length(hidden)} more")]
    Enum.flat_map(shown, &lines(&1, depth)) ++ more
  end

  defp body(%{"content_b64" => b64}, depth) when is_binary(b64) do
    [note(depth, "#{fmt_bytes(div(byte_size(b64) * 3, 4))} of binary data")]
  end

  defp body(%{"content" => text}, depth) when is_binary(text) and text != "",
    do: [note(depth, printable(text))]

  defp body(_, _), do: []

  defp note(depth, text), do: %{kind: :text, depth: depth, text: text}

  defp attrs(%{"attrs" => attrs}) when is_map(attrs) or is_list(attrs),
    do: for({k, v} <- attrs, do: {k, printable(v)})

  defp attrs(_), do: []

  defp printable(value) do
    text = if is_binary(value), do: value, else: inspect(value)

    cond do
      not String.valid?(text) -> "#{fmt_bytes(byte_size(text))} of binary data"
      String.length(text) > @max_text -> String.slice(text, 0, @max_text) <> "…"
      true -> text
    end
  end

  defp line_text(%{kind: :open} = line) do
    attrs = Enum.map_join(line.attrs, fn {k, v} -> ~s( #{k}="#{v}") end)
    "#{indent(line)}<#{line.tag}#{attrs}#{line.ending}"
  end

  defp line_text(line), do: indent(line) <> line.text

  defp indent(line), do: String.duplicate("  ", line.depth)
end
