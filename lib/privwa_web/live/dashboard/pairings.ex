defmodule PrivWaWeb.Dashboard.Pairings do
  @moduledoc "Pairing & OTP page: devices waiting to be linked and phones waiting to register."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  def panel(assigns) do
    ~H"""
    <div class="grid lg:grid-cols-2 gap-6 items-start">
      <section class="pw-panel rounded-xl">
        <h2 class="text-sm font-semibold px-5 pt-4 pb-3">Devices to link</h2>
        <p :if={@pairings == []} class="px-5 pb-5 text-sm pw-muted-text">
          No requests. They appear here when a browser asks to link with a phone number.
        </p>
        <ul :if={@pairings != []} class="border-t pw-border pw-divide">
          <li :for={p <- @pairings} class="px-5 py-4">
            <div class="flex items-baseline justify-between gap-4">
              <span class="font-medium tabular-nums">+{p.phone}</span>
              <span class="text-sm pw-muted-text">{p.platform || "Unknown device"}</span>
            </div>
            <%= case pairing_step(p, @accounts) do %>
              <% :enter_code -> %>
                <form
                  id={"approve-#{p.ref_id}"}
                  phx-submit="approve"
                  class="mt-3 flex flex-wrap items-end gap-2.5"
                >
                  <input type="hidden" name="ref" value={p.ref_id} />
                  <label class="text-xs pw-muted-text">
                    Code shown in the browser
                    <input
                      type="text"
                      name="code"
                      required
                      maxlength="9"
                      autocomplete="off"
                      class="block mt-1.5 pw-input px-3 h-9 w-40 text-sm pw-font-mono uppercase pw-text"
                      value={Map.get(@approve_code, p.ref_id, "")}
                    />
                  </label>
                  <button type="submit" class="pw-btn-primary h-9">Approve</button>
                </form>
              <% :on_phone -> %>
                <p class="text-sm pw-muted-text mt-2">
                  Approve this on the phone for +{p.phone}: open Linked devices and enter the code shown in the browser.
                </p>
              <% :finishing -> %>
                <p class="text-sm pw-muted-text mt-2">
                  Approved. Waiting for the browser to finish linking.
                </p>
            <% end %>
          </li>
        </ul>
      </section>

      <section class="pw-panel rounded-xl">
        <div class="flex items-center justify-between gap-4 px-5 pt-4 pb-3">
          <h2 class="text-sm font-semibold">Registration codes</h2>
          <button
            :if={length(@mobile_regs) > 1}
            phx-click={JS.push_focus() |> JS.push("ask_clear_mobile_codes")}
            class="pw-btn-ghost pw-btn-sm -my-1"
          >
            Delete all
          </button>
        </div>
        <p :if={@mobile_regs == []} class="px-5 pb-5 text-sm pw-muted-text">
          No codes. They appear here when a phone starts to register.
        </p>
        <ul :if={@mobile_regs != []} class="border-t pw-border pw-divide">
          <li :for={r <- @mobile_regs} class="px-5 py-3.5 flex items-center justify-between gap-4">
            <div class="min-w-0">
              <div class="font-medium tabular-nums">+{r.phone}</div>
              <div class="flex flex-wrap items-baseline gap-x-3 mt-1">
                <span class="pw-font-mono text-xl font-semibold">{r.code}</span>
                <span class="text-xs pw-muted-text">{expires(r.expires_in)}</span>
              </div>
            </div>
            <div class="flex gap-2 shrink-0">
              <.copy_button value={r.code} label={"Copy code for +#{r.phone}"} />
              <button
                phx-click="delete_mobile_code"
                phx-value-phone={r.phone}
                aria-label={"Delete code for +#{r.phone}"}
                class="pw-btn-ghost pw-btn-sm"
              >
                Delete
              </button>
            </div>
          </li>
        </ul>
      </section>
    </div>
    """
  end

  defp expires(0), do: "Expired"
  defp expires(s) when s < 60, do: "Expires in #{s} s"
  defp expires(s), do: "Expires in #{div(s, 60)} min"
end
