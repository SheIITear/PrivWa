defmodule PrivWaWeb.Dashboard.Console do
  @moduledoc "Console page: the server's own log, newest first."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  def panel(assigns) do
    assigns =
      assign(assigns, :levels, [
        {"all", "All", nil},
        {"info", "Info", nil},
        {"warning", "Warnings", Enum.count(assigns.logs, &(&1.level == :warning))},
        {"error", "Errors", Enum.count(assigns.logs, &(&1.level == :error))}
      ])

    ~H"""
    <div class="pw-fill space-y-4">
      <div class="flex flex-wrap items-center gap-3">
        <.search_input
          id="log-search"
          event="search_logs"
          value={@log_query}
          label="Search the console"
          placeholder="Search messages"
        />
        <nav class="flex gap-1" aria-label="Filter by level">
          <.filter_link
            :for={{id, label, count} <- @levels}
            patch={~p"/?#{[tab: "console", level: id]}"}
            active={@log_level == id}
            count={count}
          >
            {label}
          </.filter_link>
        </nav>
        <div class="flex gap-2 ml-auto">
          <button phx-click="toggle_log_pause" class="pw-btn-ghost w-24">
            {if @log_paused, do: "Resume", else: "Pause"}
          </button>
          <button phx-click="clear_logs" class="pw-btn-ghost">Clear</button>
        </div>
      </div>

      <div class="pw-panel rounded-xl pw-fill-rest overflow-y-auto h-[65vh] lg:h-auto py-2">
        <.empty :if={@visible_logs == []}>
          {if @logs == [], do: "No log output yet.", else: "No messages match."}
        </.empty>
        <div
          :for={l <- @visible_logs}
          :key={l.seq}
          class={["pw-log-row pw-font-mono text-xs", level_class(l.level)]}
        >
          <span class="pw-dim-text">{time(l.time)}</span>
          <span class="pw-log-level">{l.level}</span>
          <span class="whitespace-pre-wrap break-words min-w-0">{l.message}</span>
        </div>
      </div>
    </div>
    """
  end

  defp time(ms) when is_integer(ms),
    do: ms |> DateTime.from_unix!(:millisecond) |> Calendar.strftime("%H:%M:%S")

  defp time(_), do: "--:--:--"

  defp level_class(:error), do: "pw-log-error"
  defp level_class(:warning), do: "pw-log-warning"
  defp level_class(_), do: nil
end
