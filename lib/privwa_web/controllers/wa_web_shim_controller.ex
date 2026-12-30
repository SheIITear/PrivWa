defmodule PrivWaWeb.WaWebShimController do
  use PrivWaWeb, :controller

  @html """
  <!doctype html>
  <html>
  <head>
  <meta charset="utf-8">
  <title>WA Web local shim</title>
  <style>
    body { font: 13px -apple-system, system-ui, sans-serif; margin: 12px; background: #111b21; color: #e9edef; }
    code { color: #25d366; }
    #log { margin-top: 8px; white-space: pre-wrap; color: #8696a0; font-size: 11px; }
  </style>
  </head>
  <body>
  <div>WA Web local shim &mdash; keep this window open.</div>
  <div id="log"></div>
  <script>
  (function () {
    var sockets = Object.create(null);
    var logEl = document.getElementById('log');
    function log(s) {
      try { logEl.textContent = (new Date().toISOString().slice(11, 19) + ' ' + s + '\\n' + logEl.textContent).slice(0, 2000); } catch (e) {}
    }
    function reply(src, msg) { try { src.postMessage(msg, '*'); } catch (e) {} }
    window.addEventListener('message', function (ev) {
      var m = ev.data;
      if (!m || m.__washim !== 1) return;
      var src = ev.source || window.opener;
      if (!src) return;
      if (m.type === 'hello') {
        fetch('/api/noise').then(function (r) { return r.json(); }).then(function (j) {
          log('hello: ca_root=' + String(j.ca_root_public).slice(0, 12) + '... public_host=' + (j.public_host || '(none)'));
          reply(src, {
            __washim: 1,
            type: 'hello',
            ca_root_public: j.ca_root_public,
            force_fallback: j.force_fallback,
            public_host: j.public_host || null,
            mobile_tcp_host: j.mobile_tcp_host || null,
            mobile_tcp_port: j.mobile_tcp_port || null,
            registration_base_url: j.registration_base_url || null
          });
        }).catch(function (e) {
          reply(src, { __washim: 1, type: 'hello', error: String(e) });
        });
      } else if (m.type === 'open') {
        var id = m.id;
        try {
          var ws = new WebSocket(m.url);
          ws.binaryType = 'arraybuffer';
          sockets[id] = ws;
          log('open #' + id + ' -> ' + m.url);
          ws.onopen = function () { log('#' + id + ' connected'); reply(src, { __washim: 1, type: 'open', id: id }); };
          ws.onmessage = function (e) { reply(src, { __washim: 1, type: 'message', id: id, data: e.data }); };
          ws.onclose = function (e) {
            delete sockets[id];
            log('#' + id + ' closed ' + e.code + ' ' + e.reason);
            reply(src, { __washim: 1, type: 'close', id: id, code: e.code, reason: e.reason, wasClean: e.wasClean });
          };
          ws.onerror = function () { log('#' + id + ' error'); reply(src, { __washim: 1, type: 'error', id: id }); };
        } catch (e) {
          reply(src, { __washim: 1, type: 'close', id: id, code: 1006, reason: String(e), wasClean: false });
        }
      } else if (m.type === 'send') {
        var ws2 = sockets[m.id];
        if (ws2 && ws2.readyState === 1) {
          try { ws2.send(m.data); } catch (e) { reply(src, { __washim: 1, type: 'error', id: m.id, message: String(e) }); }
        }
      } else if (m.type === 'close') {
        var ws3 = sockets[m.id];
        if (ws3) { try { ws3.close(m.code || 1000, m.reason || ''); } catch (e) {} }
      } else if (m.type === 'http') {
        (function (mm) {
          var id = mm.id;
          try {
            var init = { method: mm.method || 'GET', headers: mm.headers || {} };
            if (mm.body != null) init.body = mm.body;
            fetch(mm.url, init).then(function (r) {
              return r.arrayBuffer().then(function (buf) {
                var hs = [];
                r.headers.forEach(function (v, k) { hs.push([k, v]); });
                reply(src, { __washim: 1, type: 'http-response', id: id, status: r.status, statusText: r.statusText, headers: hs, body: buf });
              });
            }).catch(function (e) {
              reply(src, { __washim: 1, type: 'http-response', id: id, error: String(e) });
            });
          } catch (e) {
            reply(src, { __washim: 1, type: 'http-response', id: id, error: String(e) });
          }
        })(m);
      }
    });
    function ready() {
      if (window.opener) window.opener.postMessage({ __washim: 1, type: 'ready' }, '*');
      log('ready');
    }
    if (document.readyState === 'complete') ready();
    else window.addEventListener('load', ready);
  })();
  </script>
  </body>
  </html>
  """

  def index(conn, _params) do
    conn
    |> put_resp_content_type("text/html")
    |> send_resp(200, @html)
  end

  def script(conn, _params) do
    candidates = [
      Application.app_dir(:privwa, "priv/web_shim/connect_private_server.js"),
      "/app/web_shim/connect_private_server.js",
      Path.expand("../../../../../../pairing/web/connect_private_server.js", __DIR__)
    ]

    case Enum.find(candidates, &File.exists?/1) do
      nil ->
        conn |> put_status(404) |> send_resp(404, "connect_private_server.js not found on server")

      path ->
        origin = default_priv_server_origin()
        env_key = {origin, file_mtime(path)}
        cache_key = {__MODULE__, :script_cache}

        body =
          case :persistent_term.get(cache_key, nil) do
            {^path, ^env_key, cached} ->
              cached

            _ ->
              rendered =
                File.read!(path)
                |> String.replace(
                  "privServer: 'http://127.0.0.1:4000'",
                  "privServer: '#{origin}'"
                )

              :persistent_term.put(cache_key, {path, env_key, rendered})
              rendered
          end

        conn
        |> put_resp_header(
          "content-disposition",
          ~s(attachment; filename="connect_private_server.js")
        )
        |> put_resp_content_type("text/plain")
        |> send_resp(200, body)
    end
  end

  defp file_mtime(path) do
    case File.stat(path, time: :posix) do
      {:ok, %{mtime: mtime}} -> mtime
      _ -> 0
    end
  end

  # Default origin the pasted WA Web connector uses to discover /api/noise and
  # open its helper popup when running locally against Docker.
  defp default_priv_server_origin do
    case System.get_env("WA_LOCAL_MUX_PORT") do
      port when is_binary(port) and port != "" ->
        bind = System.get_env("WA_LOCAL_MUX_BIND", "127.0.0.1")
        host = if bind in ["", "0.0.0.0", "::"], do: "127.0.0.1", else: bind
        "http://" <> host <> ":" <> port

      _ ->
        "http://127.0.0.1:" <> Integer.to_string(Application.get_env(:privwa, :http_port, 4000))
    end
  end
end
