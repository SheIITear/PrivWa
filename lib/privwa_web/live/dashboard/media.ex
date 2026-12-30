defmodule PrivWaWeb.Dashboard.Media do
  @moduledoc "Media page: the encrypted files stored on this server."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  @page_size 200

  def panel(assigns) do
    assigns =
      assign(assigns,
        rows: Enum.take(assigns.visible_media, @page_size),
        total: assigns.media_blobs |> Enum.map(& &1.size) |> Enum.sum()
      )

    ~H"""
    <div class="space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <.search_input
          id="media-search"
          event="search_media"
          value={@media_query}
          label="Search media"
          placeholder="Search file path"
        />
        <span :if={@media_blobs != []} class="text-sm pw-muted-text tabular-nums">
          {length(@media_blobs)} files, {fmt_bytes(@total)}
        </span>
      </div>

      <.empty :if={@rows == []}>
        {if @media_blobs == [],
          do: "No media yet. Files appear here when someone sends a photo, video or document.",
          else: "No files match."}
      </.empty>

      <ul :if={@rows != []} class="pw-panel rounded-xl pw-divide">
        <li :for={m <- @rows} class="px-5 py-2.5 flex items-center gap-4 text-sm">
          <span class="flex-1 min-w-0 pw-font-mono text-xs break-all">{m.path}</span>
          <span class="shrink-0 pw-muted-text tabular-nums">{fmt_bytes(m.size)}</span>
          <button
            phx-click={JS.push_focus() |> JS.push("ask_delete_media")}
            phx-value-path={m.path}
            aria-label={"Delete #{m.path}"}
            class="pw-btn-ghost pw-btn-sm shrink-0"
          >
            Delete
          </button>
        </li>
      </ul>
      <p :if={length(@visible_media) > length(@rows)} class="text-sm pw-muted-text">
        Showing the first {length(@rows)} of {length(@visible_media)}. Search to narrow the list.
      </p>
    </div>
    """
  end
end
