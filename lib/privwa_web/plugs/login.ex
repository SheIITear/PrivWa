defmodule PrivWaWeb.Login do
  @moduledoc """
  Password login for the dashboard. A successful sign-in is kept in the signed
  session cookie for a week, and ends early if the password changes.

  Used as a plug, it sends visitors without a login to the sign-in page.
  """
  use PrivWaWeb, :verified_routes
  import Plug.Conn
  import Phoenix.Controller, only: [redirect: 2]

  @max_age_seconds 7 * 24 * 60 * 60

  def init(opts), do: opts

  def call(conn, _opts) do
    if logged_in?(get_session(conn)) do
      conn
    else
      conn
      |> remember_page()
      |> redirect(to: ~p"/login")
      |> halt()
    end
  end

  def valid_password?(password), do: Plug.Crypto.secure_compare(password, panel_password())

  @doc "Checks session data, from a request or from a LiveView socket."
  def logged_in?(%{"wa_login" => %{"at" => at, "key" => key}}) when is_binary(key) do
    System.system_time(:second) - at < @max_age_seconds and
      Plug.Crypto.secure_compare(key, login_key())
  end

  def logged_in?(_session), do: false

  @doc "Starts a login and sends the visitor back to the page they asked for."
  def log_in(conn) do
    return_to = get_session(conn, :return_to) || ~p"/"

    conn
    |> clear_session()
    |> configure_session(renew: true)
    |> put_session("wa_login", %{"at" => System.system_time(:second), "key" => login_key()})
    # Lets log_out/1 close the dashboards that are open in this browser.
    |> put_session(:live_socket_id, "login:" <> Base.url_encode64(:crypto.strong_rand_bytes(16)))
    |> redirect(to: return_to)
  end

  def log_out(conn) do
    if id = get_session(conn, :live_socket_id),
      do: PrivWaWeb.Endpoint.broadcast(id, "disconnect", %{})

    conn |> clear_session() |> configure_session(renew: true) |> redirect(to: ~p"/login")
  end

  # Built from the matched path segments, so it always stays on this site.
  defp remember_page(%{method: "GET"} = conn) do
    query = if conn.query_string == "", do: "", else: "?" <> conn.query_string
    put_session(conn, :return_to, "/" <> Enum.join(conn.path_info, "/") <> query)
  end

  defp remember_page(conn), do: conn

  # The cookie can be read by its owner, so it holds a keyed hash and never the
  # password. A new password gives a new hash, which ends every login.
  defp login_key do
    secret = PrivWaWeb.Endpoint.config(:secret_key_base)
    :crypto.mac(:hmac, :sha256, secret, "login:" <> panel_password()) |> Base.encode64()
  end

  defp panel_password, do: Application.get_env(:privwa, :panel_password, "testing")
end
