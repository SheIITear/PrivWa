defmodule PrivWaWeb.AuthPlug do
  @moduledoc """
  Password check for the HTTP API: Basic or Bearer. Routes that fetch the session
  also accept a dashboard login, and send visitors without one to the sign-in page.
  """

  import Plug.Conn
  alias PrivWaWeb.Login

  def init(opts), do: opts

  def call(conn, opts) do
    case credentials(conn) do
      {:ok, password} -> if Login.valid_password?(password), do: conn, else: deny(conn)
      :error -> if session?(conn), do: Login.call(conn, opts), else: deny(conn)
    end
  end

  defp session?(conn), do: conn.private[:plug_session_fetch] == :done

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

  defp deny(conn) do
    body = JSON.encode!(%{error: "unauthorized", hint: "HTTP Basic auth with the panel password"})

    conn
    |> put_resp_header("www-authenticate", ~s(Basic realm="privwa"))
    |> put_resp_content_type("application/json")
    |> send_resp(401, body)
    |> halt()
  end
end
