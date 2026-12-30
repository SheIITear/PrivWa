defmodule PrivWaWeb.SessionController do
  use PrivWaWeb, :controller

  alias PrivWaWeb.Login

  def new(conn, _params) do
    if Login.logged_in?(get_session(conn)),
      do: redirect(conn, to: ~p"/"),
      else: render(conn, :new, page_title: "Sign in", error: nil)
  end

  def create(conn, params) do
    password = params["password"]

    if is_binary(password) and Login.valid_password?(password) do
      Login.log_in(conn)
    else
      conn
      |> put_status(422)
      |> render(:new, page_title: "Sign in", error: "Wrong password. Try again.")
    end
  end

  def delete(conn, _params), do: Login.log_out(conn)
end
