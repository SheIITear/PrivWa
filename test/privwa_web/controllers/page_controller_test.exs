defmodule PrivWaWeb.PageControllerTest do
  use PrivWaWeb.ConnCase

  test "GET / without panel credentials is rejected", %{conn: conn} do
    conn = get(conn, ~p"/")
    assert text_response(conn, 401) =~ "password required"
  end
end
