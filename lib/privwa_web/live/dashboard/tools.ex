defmodule PrivWaWeb.Dashboard.Tools do
  @moduledoc "Tools page: send a test message, set the webhook, and bulk deletes."
  use PrivWaWeb, :html

  def panel(assigns) do
    assigns =
      assign(assigns, :bulk, [
        {"accounts", length(assigns.accounts), "ask_delete_all_accounts"},
        {"groups", length(assigns.groups), "ask_delete_all_groups"},
        {"media files", assigns.media_count, "ask_clear_media"}
      ])

    ~H"""
    <div class="grid lg:grid-cols-2 gap-6 items-start">
      <section class="pw-panel rounded-xl p-5">
        <h2 class="text-base font-semibold">Send a test message</h2>
        <form id="inject-form" phx-submit="inject" class="space-y-4 mt-4">
          <label class="block text-sm">
            To
            <input
              type="text"
              name="to"
              required
              autocomplete="off"
              placeholder="15551234567@s.whatsapp.net"
              class="block w-full mt-1.5 pw-input px-3 h-10 text-xs pw-font-mono"
            />
          </label>
          <label class="block text-sm">
            From (optional)
            <input
              type="text"
              name="from"
              autocomplete="off"
              placeholder="15557654321@s.whatsapp.net"
              class="block w-full mt-1.5 pw-input px-3 h-10 text-xs pw-font-mono"
            />
          </label>
          <label class="block text-sm">
            Message
            <input
              type="text"
              name="text"
              autocomplete="off"
              class="block w-full mt-1.5 pw-input px-3 h-10 text-sm"
            />
          </label>
          <button type="submit" class="pw-btn-primary">Send message</button>
        </form>
      </section>

      <div class="space-y-6">
        <section class="pw-panel rounded-xl p-5">
          <h2 class="text-base font-semibold">Webhook</h2>
          <form id="webhook-form" phx-submit="save_webhook" class="mt-4">
            <label for="webhook-url" class="block text-sm mb-1.5">
              Send every message stanza to this URL
            </label>
            <div class="flex gap-2.5">
              <input
                id="webhook-url"
                type="text"
                name="url"
                value={@webhook_url}
                autocomplete="off"
                placeholder="http://127.0.0.1:9000/hook"
                class="flex-1 min-w-0 pw-input px-3 h-10 text-xs pw-font-mono"
              />
              <button type="submit" class="pw-btn-ghost h-10">Save webhook</button>
            </div>
          </form>
        </section>

        <section class="pw-panel rounded-xl">
          <h2 class="text-base font-semibold px-5 pt-5 pb-2">Delete data</h2>
          <ul class="pw-divide">
            <li
              :for={{name, count, event} <- @bulk}
              class="px-5 py-3 flex items-center justify-between gap-4 text-sm"
            >
              <span class="tabular-nums">{count} {name}</span>
              <button
                phx-click={JS.push_focus() |> JS.push(event)}
                disabled={count == 0}
                class="pw-btn-danger pw-btn-sm"
              >
                Delete all {name}
              </button>
            </li>
          </ul>
        </section>
      </div>
    </div>
    """
  end
end
