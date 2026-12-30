import Config

# config/runtime.exs is executed for all environments, including
# during releases. It is executed after compilation and before the
# system starts, so it is typically used to load production configuration
# and secrets from environment variables or elsewhere. Do not define
# any compile-time configuration in here, as it won't be applied.
# The block below contains prod specific runtime configuration.

# ## Using releases
#
# If you use `mix release`, you need to explicitly enable the server
# by passing the PHX_SERVER=true when you start it:
#
#     PHX_SERVER=true bin/privwa start
#
# Alternatively, you can use `mix phx.gen.release` to generate a `bin/server`
# script that automatically sets the env var above.
if System.get_env("PHX_SERVER") do
  config :privwa, PrivWaWeb.Endpoint, server: true
end

http_port = String.to_integer(System.get_env("WA_HTTP_PORT") || System.get_env("PORT", "4000"))
https_port = String.to_integer(System.get_env("WA_HTTPS_PORT", "4443"))

if panel_password = System.get_env("WA_API_PASSWORD") do
  config :privwa, panel_password: panel_password
end

config :privwa, PrivWaWeb.Endpoint,
  http: [port: http_port]

config :privwa, http_port: http_port, https_port: https_port

# Resolve the app's priv dir for both `mix phx.server` and OTP releases.
priv_dir =
  case :code.priv_dir(:privwa) do
    dir when is_list(dir) -> List.to_string(dir)
    _ -> Path.expand("../priv", __DIR__)
  end

# TLS listener for wss:// and https:// media. Uses the self-signed test cert
# in priv/certs unless WA_CERTS_DIR / WA_TLS_CERT / WA_TLS_KEY override it.
certs_dir = System.get_env("WA_CERTS_DIR") || Path.join(priv_dir, "certs")

config :privwa, PrivWaWeb.Endpoint,
  https: [
    port: https_port,
    cipher_suite: :compatible,
    # Prefer X25519 first: Tigon /v2 clients only send key_share for X25519 and
    # abort on HelloRetryRequest if server asks for another group's share.
    thousand_island_options: [transport_options: [eccs: [:x25519, :secp256r1]]],
    keyfile: System.get_env("WA_TLS_KEY") || Path.join(certs_dir, "localhost.key"),
    certfile: System.get_env("WA_TLS_CERT") || Path.join(certs_dir, "localhost.crt")
  ]

# DETS tables (accounts, devices, signal keys, queues, media, ...).
if data_dir = System.get_env("WA_DATA_DIR") do
  config :privwa, data_dir: data_dir
end

# Bind address for HTTP/HTTPS, the raw mobile Noise TCP listener and the
# single-port mux. WA_BIND_IP=0.0.0.0 exposes everything (LAN / container).
if bind = System.get_env("WA_BIND_IP") do
  ip = bind |> String.split(".") |> Enum.map(&String.to_integer/1) |> List.to_tuple()

  config :privwa, PrivWaWeb.Endpoint,
    http: [ip: ip],
    https: [ip: ip]

  config :privwa, mobile_ip: ip, mux_ip: ip
end

# Hostname advertised in w:m media_conn and profile/group picture URLs.
# The vphone is a separate VM, so it must be the host's LAN IP (e.g.
# 192.168.64.1:4443), not 127.0.0.1:4443 which would point at the phone itself.
if media_host = System.get_env("WA_MEDIA_HOST") do
  config :privwa, :media_host, media_host
end

# Scheme used when building client-facing URLs (media upload/download, profile
# pictures). Defaults to https (clients connect over TLS); set to http when
# serving plain HTTP behind a TLS-terminating tunnel/proxy.
if scheme = System.get_env("WA_PUBLIC_SCHEME") do
  config :privwa, :public_scheme, scheme
end

# Fixed public endpoint ("host:port") advertised to clients when no tunnel
# discovery is active (e.g. a custom domain in front of the mux).
if public_host = System.get_env("WA_PUBLIC_HOST") do
  if public_host != "" do
    config :privwa, :public_host, public_host
  end
end

# Always advertise WA_MEDIA_HOST instead of guessing a same-subnet interface
# address (needed when clients reach the server through a proxy/domain).
if System.get_env("WA_MEDIA_HOST_FORCE") in ["1", "true", "yes"] do
  config :privwa, :media_host_force, true
end

# Single-port multiplexer (TLS / plain HTTP / mobile Noise on one port).
if mux_port = System.get_env("WA_MUX_PORT") do
  config :privwa, mux_port: String.to_integer(mux_port)
end

if config_env() == :dev do
  # Reload browser tabs when matching files change.
  config :privwa, PrivWaWeb.Endpoint,
    live_reload: [
      web_console_logger: true,
      patterns: [
        # Static assets, except user uploads
        ~r"priv/static/(?!uploads/).*\.(js|css|png|jpeg|jpg|gif|svg)$"E,
        # Router, Controllers, LiveViews and LiveComponents
        ~r"lib/privwa_web/router\.ex$"E,
        ~r"lib/privwa_web/(controllers|live|components)/.*\.(ex|heex)$"E,
        ~r"lib/wa/.*\.ex$"E
      ]
    ]
end

if config_env() == :prod do
  # The dashboard / admin API is reachable through the public tunnel too, so
  # refuse to boot with the default development password.
  panel_password = System.get_env("WA_API_PASSWORD")

  if is_nil(panel_password) or panel_password == "testing" or String.length(panel_password) < 12 do
    raise "WA_API_PASSWORD must be set to a strong password (>= 12 chars, not \"testing\") in production"
  end

  # The secret key base is used to sign/encrypt cookies and other secrets.
  # A default value is used in config/dev.exs and config/test.exs but you
  # want to use a different value for prod and you most likely don't want
  # to check this value into version control, so we use an environment
  # variable instead.
  secret_key_base =
    System.get_env("SECRET_KEY_BASE") ||
      raise """
      environment variable SECRET_KEY_BASE is missing.
      You can generate one by calling: mix phx.gen.secret
      """

  # Older docker-compose.yml files shipped this key as a default. It is public,
  # so anyone could use it to forge a dashboard login.
  published_key = "ahPVitaeztBafG0TiTGjxNWTNflGlw5nOYDuS724yNQAQruqYoOJm91je46yHwhw"

  if secret_key_base == published_key or byte_size(secret_key_base) < 64 do
    raise "SECRET_KEY_BASE must be your own random value (>= 64 chars). " <>
            "Generate one with: mix phx.gen.secret"
  end

  host = System.get_env("PHX_HOST") || "example.com"

  config :privwa, :dns_cluster_query, System.get_env("DNS_CLUSTER_QUERY")

  config :privwa, PrivWaWeb.Endpoint,
    url: [host: host, port: 443, scheme: "https"],
    secret_key_base: secret_key_base,
    # Dashboard is behind HTTP Basic auth + session cookie (`SameSite=Lax`) and
    # LiveView mount checks session["wa_auth"]. Operators open the console via
    # tunnel host, LAN IP or published mux port; restrict WS origins to none.
    check_origin: false

  # ## SSL Support
  #
  # To get SSL working, you will need to add the `https` key
  # to your endpoint configuration:
  #
  #     config :privwa, PrivWaWeb.Endpoint,
  #       https: [
  #         ...,
  #         port: 443,
  #         cipher_suite: :strong,
  #         keyfile: System.get_env("SOME_APP_SSL_KEY_PATH"),
  #         certfile: System.get_env("SOME_APP_SSL_CERT_PATH")
  #       ]
  #
  # The `cipher_suite` is set to `:strong` to support only the
  # latest and more secure SSL ciphers. This means old browsers
  # and clients may not be supported. You can set it to
  # `:compatible` for wider support.
  #
  # `:keyfile` and `:certfile` expect an absolute path to the key
  # and cert in disk or a relative path inside priv, for example
  # "priv/ssl/server.key". For all supported SSL configuration
  # options, see https://plug.hexdocs.pm/Plug.SSL.html#configure/1
  #
  # We also recommend setting `force_ssl` in your config/prod.exs,
  # ensuring no data is ever sent via http, always redirecting to https:
  #
  #     config :privwa, PrivWaWeb.Endpoint,
  #       force_ssl: [hsts: true]
  #
  # Check `Plug.SSL` for all available options in `force_ssl`.
end
