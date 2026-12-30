defmodule PrivWaWeb.Dashboard.ClientSetup do
  @moduledoc "Client setup page: patch an Android APK, connect WhatsApp Web, and copy server keys."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  def panel(assigns) do
    ~H"""
    <div class="space-y-10">
      <div class="grid lg:grid-cols-2 gap-6 items-start">
        <section class="pw-panel rounded-xl p-5 min-w-0">
          <h2 class="text-base font-semibold">Android</h2>
          <p class="text-sm pw-muted-text mt-1">
            Upload an unmodified WhatsApp APK. The server returns a copy that connects here.
          </p>

          <form action={~p"/apk/patch"} method="post" enctype="multipart/form-data" class="mt-5">
            <input type="hidden" name="_csrf_token" value={get_csrf_token()} />
            <input type="hidden" name="html" value="1" />
            <label for="apk-files" class="block text-sm mb-1.5">
              <code class="pw-font-mono text-xs">base.apk</code>
              and every <code class="pw-font-mono text-xs">split_config</code> file
            </label>
            <input
              id="apk-files"
              type="file"
              name="files[]"
              multiple
              required
              accept=".apk,application/vnd.android.package-archive"
              class="w-full text-sm pw-input pw-file"
            />
            <p class="text-sm mt-3">
              <%= if @public_host do %>
                <span class="pw-muted-text">The app will connect to</span>
                <code class="pw-font-mono text-xs break-all">{@public_host}</code>
              <% else %>
                <span class="pw-warn-text">Start the tunnel first. The app needs a public endpoint.</span>
              <% end %>
            </p>
            <button type="submit" class="pw-btn-primary mt-4">Upload and patch</button>
          </form>

          <h3 class="text-sm font-semibold mt-7">Install the patched app</h3>
          <p class="text-sm pw-muted-text mt-1">
            From the computer the phone is plugged into. This also installs the server certificate and saves the endpoint.
          </p>
          <pre class="pw-code pw-font-mono text-xs rounded-lg p-3 mt-2 overflow-x-auto">WA_SERVER_API=http://{@public_host || "HOST:PORT"} \
    python3 apk_patcher/patch_apk.py install --dir DIR</pre>
        </section>

        <section class="pw-panel rounded-xl p-5 min-w-0">
          <h2 class="text-base font-semibold">WhatsApp Web</h2>
          <ol class="pw-steps text-sm mt-4">
            <li>
              <a href="/connect_private_server.js" target="_blank" class="underline">Open the connector script</a>
              and copy all of it.
            </li>
            <li>
              Open <code class="pw-font-mono text-xs">https://web.whatsapp.com</code>
              in Chrome, then open the DevTools console. Chrome may ask you to type
              <code class="pw-font-mono text-xs">allow pasting</code> first.
            </li>
            <li>
              On another computer, paste this first: <pre class="pw-code pw-font-mono text-xs rounded-lg p-3 mt-2 overflow-x-auto">window.__waPrivConfig = &#123; tunnel: "http://{@public_host || "HOST:PORT"}" &#125;;</pre>
            </li>
            <li>Paste the script and press Enter. Allow the popup it opens.</li>
            <li>
              Choose <em class="not-italic font-medium">Link with phone number</em>, then enter the code on the phone under Linked devices.
            </li>
          </ol>
        </section>
      </div>

      <section>
        <h2 class="text-base font-semibold mb-1">Server details</h2>
        <div class="pw-divide">
          <.copy_row :if={@public_host} label="Public endpoint" value={@public_host} />
          <.copy_row label="Registration API base URL" value={@reg_base_url} />
          <.copy_row label="Noise CA root (public)" value={@noise_ca} />
          <.copy_row label="Registration public key" value={@reg_pub} />
        </div>
      </section>
    </div>
    """
  end
end
