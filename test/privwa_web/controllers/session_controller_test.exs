defmodule PrivWaWeb.SessionControllerTest do
  use PrivWaWeb.ConnCase

  defp sign_in(conn), do: conn |> post(~p"/login", %{"password" => "testing"}) |> recycle()

  defp basic(conn, password),
    do: put_req_header(conn, "authorization", "Basic " <> Base.encode64("admin:" <> password))

  test "the dashboard sends visitors to the sign-in page, without a browser popup", %{conn: conn} do
    conn = get(conn, "/?tab=accounts")
    assert redirected_to(conn) == "/login"
    assert get_resp_header(conn, "www-authenticate") == []

    # Signing in returns to the page that was asked for.
    conn = conn |> recycle() |> post(~p"/login", %{"password" => "testing"})
    assert redirected_to(conn) == "/?tab=accounts"
    assert conn |> recycle() |> get("/?tab=accounts") |> html_response(200) =~ "Sign out"
  end

  test "a wrong or missing password shows an error and does not sign in", %{conn: conn} do
    for params <- [%{"password" => "nope"}, %{}, %{"password" => %{"a" => "b"}}] do
      conn = post(conn, ~p"/login", params)
      assert html_response(conn, 422) =~ "Wrong password"
      assert conn |> recycle() |> get("/") |> redirected_to() == "/login"
    end
  end

  test "signing out ends the login", %{conn: conn} do
    conn = conn |> sign_in() |> delete(~p"/logout")
    assert redirected_to(conn) == "/login"
    assert conn |> recycle() |> get("/") |> redirected_to() == "/login"
  end

  test "changing the password ends existing logins", %{conn: conn} do
    conn = sign_in(conn)
    old = Application.get_env(:privwa, :panel_password)
    Application.put_env(:privwa, :panel_password, "another-password")

    on_exit(fn ->
      if old,
        do: Application.put_env(:privwa, :panel_password, old),
        else: Application.delete_env(:privwa, :panel_password)
    end)

    assert conn |> get("/") |> redirected_to() == "/login"
  end

  test "a login expires after a week" do
    conn = post(build_conn(), ~p"/login", %{"password" => "testing"})
    login = get_session(conn, "wa_login")
    assert PrivWaWeb.Login.logged_in?(%{"wa_login" => login})

    week_old = %{login | "at" => login["at"] - 7 * 24 * 60 * 60}
    refute PrivWaWeb.Login.logged_in?(%{"wa_login" => week_old})
  end

  test "the API needs the password itself, not a dashboard login", %{conn: conn} do
    assert conn |> sign_in() |> get("/api/stats") |> json_response(401)
    assert conn |> basic("wrong") |> get("/api/stats") |> json_response(401)
    assert conn |> basic("testing") |> get("/api/stats") |> json_response(200)
  end

  test "APK pages accept a dashboard login or the password", %{conn: conn} do
    page = "/api/apk/jobs/none/page"
    assert conn |> get(page) |> redirected_to() == "/login"
    assert conn |> basic("wrong") |> get(page) |> json_response(401)
    assert conn |> basic("testing") |> get(page) |> response(404)
    assert conn |> sign_in() |> get(page) |> response(404)

    assert conn |> post("/apk/patch") |> redirected_to() == "/login"
    assert conn |> sign_in() |> post("/apk/patch") |> json_response(400)
  end
end
