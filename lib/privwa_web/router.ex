defmodule PrivWaWeb.Router do
  use PrivWaWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {PrivWaWeb.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  scope "/", PrivWaWeb do
    pipe_through :browser

    get "/login", SessionController, :new
    post "/login", SessionController, :create
    delete "/logout", SessionController, :delete
  end

  # Dashboard: password sign-in (config :privwa, :panel_password, default
  # "testing"). DashboardLive.mount/3 checks the login again for the websocket.
  scope "/", PrivWaWeb do
    pipe_through [:browser, PrivWaWeb.Login]

    live "/", DashboardLive
    # The dashboard's upload form. Scripts use /api/apk/patch.
    post "/apk/patch", ApkPatchController, :create
  end

  # Raw WhatsApp protocol WebSocket (no plugs beyond routing).
  get "/ws/chat", PrivWaWeb.WsChatController, :upgrade

  scope "/v2", PrivWaWeb do
    pipe_through :api

    post "/exist", MobileRegistrationController, :exist
    post "/code", MobileRegistrationController, :code
    post "/register", MobileRegistrationController, :register
    post "/challenge", MobileRegistrationController, :challenge
    post "/security", MobileRegistrationController, :security
    post "/consent", MobileRegistrationController, :consent
    post "/passkey_auth", MobileRegistrationController, :passkey_auth

    get "/exist", MobileRegistrationController, :exist_ios
    get "/invite_preview", MobileRegistrationController, :invite_preview
    post "/pre_pn_client_log", MobileRegistrationController, :client_log
    post "/client_log", MobileRegistrationController, :client_log
    get "/reg_onboard_abprop", MobileRegistrationController, :abprop
    post "/reg_onboard_abprop", MobileRegistrationController, :abprop
  end

  # Local WhatsApp media host (served on the HTTPS listener as well).
  post "/mms/*path", PrivWaWeb.MediaController, :upload
  get "/mms/*path", PrivWaWeb.MediaController, :download
  delete "/mms/*path", PrivWaWeb.MediaController, :delete
  # Business cover photo upload host (`/pps/biz-cover-photo/<token>`).
  post "/pps/*path", PrivWaWeb.MediaController, :upload_pps

  scope "/", PrivWaWeb do
    pipe_through :api

    get "/status.php", MobileRegistrationController, :status_php
    post "/falco/pigeon_nest", MobileRegistrationController, :pigeon_nest
    post "/falco/pigeon_health_metrics", MobileRegistrationController, :pigeon_nest
    post "/wa_fls_upload_check", MobileRegistrationController, :fls_upload_check
    get "/wa/static/network_resource", MobileRegistrationController, :network_resource
    get "/wa/static/downloadable", MobileRegistrationController, :downloadable
    post "/prewarm", MobileRegistrationController, :prewarm
    post "/graphql", MobileRegistrationController, :graphql
  end

  scope "/api", PrivWaWeb do
    pipe_through :api

    get "/noise", APIController, :noise
    get "/simulated_accounts", APIController, :simulated_accounts
  end

  scope "/", PrivWaWeb do
    pipe_through :api

    get "/__waweb_shim", WaWebShimController, :index
    get "/connect_private_server.js", WaWebShimController, :script
  end

  # Everything else (metrics, traffic, pairings, accounts, groups, queues,
  # media/prekey inspection, inject, webhook, reset) needs the panel password.
  scope "/api", PrivWaWeb do
    pipe_through [:api, PrivWaWeb.AuthPlug]

    get "/stats", APIController, :stats
    get "/traffic/recent", APIController, :traffic
    get "/pairings", APIController, :pairings
    get "/pairing/codes", APIController, :pairing_codes
    post "/pairings/:ref/approve", APIController, :approve
    post "/inject", APIController, :inject
    get "/webhook", APIController, :webhook_get
    post "/webhook", APIController, :webhook_set
    get "/accounts", APIController, :accounts
    get "/devices", APIController, :devices
    get "/mobile/registrations", APIController, :mobile_registrations
    post "/devices/:jid/remove", APIController, :device_remove
    post "/accounts/:phone/remove", APIController, :account_remove
    get "/newsletters", APIController, :newsletters
    get "/queues/:jid", APIController, :queue
    post "/queues/:jid/clear", APIController, :queue_clear
    post "/sessions/:jid/kick", APIController, :kick_session
    get "/groups", APIController, :groups
    get "/groups/:jid", APIController, :group
    post "/groups/:jid/remove", APIController, :group_remove
    get "/media", APIController, :media
    get "/prekeys/:jid", APIController, :prekeys
    delete "/prekeys/:jid", APIController, :clear_prekeys
    post "/prekeys/:jid/request_upload", APIController, :request_prekey_upload
    get "/business/catalog/:jid", APIController, :business_catalog_get
    post "/business/catalog/:jid", APIController, :business_catalog_set
    post "/reset", APIController, :reset
    get "/appstate/:jid", APIController, :appstate
    post "/appstate/:jid/clear", APIController, :appstate_clear
    post "/appstate/:jid/notify", APIController, :appstate_notify
    post "/appstate/:jid/trim", APIController, :appstate_trim
    post "/appstate/:jid/put", APIController, :appstate_put
  end

  # APK patcher: authenticated multipart upload -> background patch job ->
  # status JSON / human HTML page / patched APK or zip download.
  scope "/api", PrivWaWeb do
    pipe_through [:api, PrivWaWeb.AuthPlug]

    post "/apk/patch", ApkPatchController, :create
    get "/apk/jobs/:id", ApkPatchController, :show
  end

  # Opened from the dashboard as well as from scripts, so a login works here too.
  pipeline :apk_download do
    plug :fetch_session
  end

  scope "/api", PrivWaWeb do
    pipe_through [:apk_download, PrivWaWeb.AuthPlug]

    get "/apk/jobs/:id/download", ApkPatchController, :download
    get "/apk/jobs/:id/file/:name", ApkPatchController, :file
    get "/apk/jobs/:id/page", ApkPatchController, :page
  end
end
