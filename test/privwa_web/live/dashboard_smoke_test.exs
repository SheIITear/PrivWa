defmodule PrivWaWeb.DashboardSmokeTest do
  use ExUnit.Case
  import Phoenix.ConnTest
  import Phoenix.LiveViewTest

  @endpoint PrivWaWeb.Endpoint

  defp authed_conn do
    Phoenix.ConnTest.build_conn()
    |> Plug.Conn.put_req_header("authorization", "Basic " <> Base.encode64("x:testing"))
  end

  test "overview shows server process info, cpu/ram stats and client domain" do
    {:ok, view, html} = live(authed_conn(), "/")

    assert html =~ "Server process"
    assert html =~ "Down speed"
    assert html =~ "Up speed"
    assert html =~ "Uptime"
    assert html =~ "Load avg 1m"
    assert html =~ "Host RAM"
    assert html =~ ~s(data-pw-set="rose")
    assert html =~ ~s(data-pw-set="azure")
    assert html =~ ~s(data-pw-set="crimson")
    assert html =~ "Point clients to this server"
    assert html =~ "Server domain"
    assert html =~ "Registration API base URL"
    assert html =~ "Top BEAM processes"
    assert render(view) =~ "Elixir / OTP"
  end

  test "tab navigation keeps search queries and live traffic stream working" do
    conn = authed_conn()
    {:ok, view, _html} = live(conn, "/")

    view |> element(~s(nav a[href="/?tab=groups"])) |> render_click()
    view |> form("form[phx-change=search_groups]", %{q: "abc"}) |> render_change()
    assert render(view) =~ ~s(value="abc")

    view |> element(~s(nav a[href="/?tab=accounts"])) |> render_click()
    view |> form("form[phx-change=search_accounts]", %{q: "1555"}) |> render_change()
    assert render(view) =~ ~s(value="1555")

    view |> element(~s(nav a[href="/?tab=traffic"])) |> render_click()

    entry = %{
      seq: 999_999,
      dir: :in,
      tag: "message",
      jid: "x@s.whatsapp.net",
      node: %{"tag" => "message", "attrs" => %{"id" => "1"}}
    }

    send(view.pid, {:stanza, entry})
    assert render(view) =~ "traffic-999999"

    view |> element(~s(nav a[href="/?tab=accounts"])) |> render_click()
    assert render(view) =~ ~s(value="1555")
  end

  test "console tab shows live server log lines and filters by level" do
    {:ok, view, _html} = live(authed_conn(), "/?tab=console")

    WA.Core.LogRing.push(:info, "console-test-line")
    WA.Core.LogRing.push(:error, "console-test-error")
    _ = :sys.get_state(WA.Core.LogRing)

    html = render(view)
    assert html =~ "console-test-line"
    assert html =~ "console-test-error"

    # filter to errors only
    html = view |> element(~s(button[phx-value-level="error"])) |> render_click()
    assert html =~ "console-test-error"
    refute html =~ "console-test-line"

    # search filter
    view |> element(~s(button[phx-value-level="all"])) |> render_click()
    view |> form("form[phx-change=search_logs]", %{q: "console-test-error"}) |> render_change()
    assert render(view) =~ "console-test-error"
  end

  test "account and group deletion flow via confirmation modal" do
    acct = WA.Core.Accounts.ensure_account("15559990001")
    phone = acct.phone
    {:ok, grp} = WA.Features.Groups.create("15559990001@s.whatsapp.net", "UITestGroup", [], %{})
    group_jid = grp["jid"]

    {:ok, view, _html} = live(authed_conn(), "/?tab=accounts")

    # Delete account -> confirmation modal appears -> cancel keeps the account
    html = view |> element(~s(button[phx-value-phone="#{phone}"])) |> render_click()
    assert html =~ "Delete account #{phone}?"

    view |> element(~s(button[phx-click="cancel_confirm"])) |> render_click()
    refute render(view) =~ "Delete account #{phone}?"
    assert WA.Core.Accounts.get_account(phone) != nil

    # Confirm deletion
    view |> element(~s(button[phx-value-phone="#{phone}"])) |> render_click()
    view |> element(~s(button[phx-click="confirm_action"])) |> render_click()
    assert WA.Core.Accounts.get_account(phone) == nil
    refute render(view) =~ "#{phone}@s.whatsapp.net"

    # Delete group
    view |> element(~s(nav a[href="/?tab=groups"])) |> render_click()
    assert render(view) =~ "UITestGroup"
    view |> element(~s(button[phx-value-jid="#{group_jid}"])) |> render_click()
    view |> element(~s(button[phx-click="confirm_action"])) |> render_click()
    assert WA.Features.Groups.get(group_jid) == nil
  end

  test "served WA Web shim script injects Docker host mux port instead of hardcoded 4000" do
    old_port = System.get_env("WA_LOCAL_MUX_PORT")
    old_bind = System.get_env("WA_LOCAL_MUX_BIND")
    System.put_env("WA_LOCAL_MUX_PORT", "17888")
    System.put_env("WA_LOCAL_MUX_BIND", "0.0.0.0")

    on_exit(fn ->
      if old_port,
        do: System.put_env("WA_LOCAL_MUX_PORT", old_port),
        else: System.delete_env("WA_LOCAL_MUX_PORT")

      if old_bind,
        do: System.put_env("WA_LOCAL_MUX_BIND", old_bind),
        else: System.delete_env("WA_LOCAL_MUX_BIND")
    end)

    conn = authed_conn() |> get("/connect_private_server.js")
    body = response(conn, 200)
    assert body =~ "privServer: 'http://127.0.0.1:17888'"
    refute body =~ "privServer: 'http://127.0.0.1:4000'"
  end
end
