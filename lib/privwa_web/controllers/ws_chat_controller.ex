defmodule PrivWaWeb.WsChatController do
  @moduledoc "Upgrades GET /ws/chat to the WhatsApp protocol WebSocket."

  use PrivWaWeb, :controller

  def upgrade(conn, _params) do
    conn
    |> WebSockAdapter.upgrade(WA.Transport.WS, :ok, timeout: :infinity, max_frame_size: 16_777_216)
    |> halt()
  end
end
