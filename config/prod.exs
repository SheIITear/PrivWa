import Config

# Static assets are served directly from priv/static (built by the Dockerfile);
# no digest manifest is required.
#
# This private server speaks plain HTTP, HTTPS and raw Noise on the same mux
# port (and sits behind a TCP tunnel / reverse proxy), so force_ssl is
# intentionally disabled: redirecting HTTP -> HTTPS would break the plain
# HTTP registration endpoints and the web console shim.
config :privwa, PrivWaWeb.Endpoint, force_ssl: false

# Do not print debug messages in production
config :logger, level: :info

# Runtime production configuration, including reading
# of environment variables, is done on config/runtime.exs.
