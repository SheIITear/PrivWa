defmodule PrivWaWeb.AuthPlug do

  import Plug.Conn

  def init(opts), do: opts

  def call(conn, _opts) do
    case credentials(conn) do
      {:ok, password} ->
        if valid?(password) do
          conn
          |> maybe_mark_session()
          |> assign(:wa_authenticated, true)
        else
          deny(conn)
        end

      :error ->
        deny(conn)
    end
  end

  defp valid?(password) do
    expected = Application.get_env(:privwa, :panel_password, "testing")
    Plug.Crypto.secure_compare(password, expected)
  end

  defp credentials(conn) do
    case get_req_header(conn, "authorization") do
      ["Basic " <> encoded | _] ->
        case Base.decode64(String.trim(encoded)) do
          {:ok, decoded} ->
            case String.split(decoded, ":", parts: 2) do
              [_user, pass] -> {:ok, pass}
              [pass] -> {:ok, pass}
            end

          :error ->
            :error
        end

      ["Bearer " <> token | _] ->
        {:ok, String.trim(token)}

      _ ->
        :error
    end
  end

  # Browser sessions: remember a successful login in the session so the
  # LiveView websocket (which reuses the session cookie) can verify it.
  defp maybe_mark_session(conn) do
    if conn.private[:plug_session_fetch] == :done do
      put_session(conn, :wa_auth, true)
    else
      conn
    end
  end

  defp deny(conn) do
    body =
      if String.starts_with?(conn.request_path, "/api/") do
        JSON.encode!(%{error: "unauthorized", hint: "HTTP Basic auth with the panel password"})
      else
        "401 unauthorized — password required"
      end

    conn
    |> put_resp_header("www-authenticate", ~s(Basic realm="privwa"))
    |> put_resp_content_type(if(String.starts_with?(conn.request_path, "/api/"), do: "application/json", else: "text/plain"))
    |> send_resp(401, body)
    |> halt()
  end
end
