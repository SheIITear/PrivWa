defmodule PrivWaWeb.DashboardSmokeTest do
  use ExUnit.Case
  import Phoenix.ConnTest
  import Phoenix.LiveViewTest

  @endpoint PrivWaWeb.Endpoint

  defp authed_conn do
    Phoenix.ConnTest.build_conn() |> post("/login", %{"password" => "testing"}) |> recycle()
  end

  test "overview shows the endpoint state, traffic and online devices" do
    {:ok, _view, html} = live(authed_conn(), "/")

    assert html =~ "Phones cannot connect from outside"
    assert html =~ "Traffic, last 5 minutes"
    assert html =~ "Online accounts"
  end

  test "system and client setup pages show server internals and keys" do
    {:ok, _view, html} = live(authed_conn(), "/?tab=system")
    assert html =~ "Server process"
    assert html =~ "Host memory used"
    assert html =~ "Uptime"
    assert html =~ "Largest BEAM processes"

    {:ok, _view, html} = live(authed_conn(), "/?tab=apk")
    assert html =~ "Registration API base URL"
    assert html =~ WA.Core.Crypto.root_public_hex()
  end

  test "a session without a login is sent to the sign-in page" do
    assert {:ok, socket} = PrivWaWeb.DashboardLive.mount(%{}, %{}, %Phoenix.LiveView.Socket{})
    assert socket.redirected == {:redirect, %{status: 302, to: "/login"}}
  end

  test "accounts can be filtered by status and opened from the URL" do
    online = WA.Core.Accounts.ensure_account("15559990011")
    offline = WA.Core.Accounts.ensure_account("15559990012")
    {:ok, device} = WA.Core.Accounts.ensure_primary_device(online.phone, %{platform: "ios"})
    WA.Core.Telemetry.connection_up(device["jid"])

    on_exit(fn ->
      WA.Core.Telemetry.connection_down(device["jid"])
      WA.Core.Accounts.remove_account(online.phone)
      WA.Core.Accounts.remove_account(offline.phone)
    end)

    {:ok, view, html} = live(authed_conn(), "/?tab=accounts&status=online")
    assert html =~ "+15559990011"
    refute html =~ "+15559990012"

    html = view |> element("a.pw-account-row", "+15559990011") |> render_click()
    assert_patched(view, "/?account=#{online.lid_user}&status=online&tab=accounts")
    assert html =~ "iPhone"
    assert html =~ "Disconnect"
  end

  test "pairings that need the real phone do not offer a code form" do
    phone = "15559990021"
    {:ok, _} = WA.Core.Accounts.ensure_primary_device(phone, %{platform: "android"})
    on_exit(fn -> WA.Core.Accounts.remove_account(phone) end)

    {:ok, on_phone} =
      WA.Features.Pairing.companion_hello_primary(
        self(),
        phone <> "@s.whatsapp.net",
        "x",
        "k",
        "Chrome"
      )

    {:ok, by_code} =
      WA.Features.Pairing.companion_hello(
        self(),
        "15559990022@s.whatsapp.net",
        "x",
        "k",
        "Chrome"
      )

    {:ok, view, html} = live(authed_conn(), "/?tab=pairings")
    refute has_element?(view, "#approve-" <> WA.Features.Pairing.ref_id(on_phone))
    assert has_element?(view, "#approve-" <> WA.Features.Pairing.ref_id(by_code))
    assert html =~ "Approve this on the phone for +#{phone}"
  end

  test "tab navigation keeps search queries and live traffic working" do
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
    send(view.pid, :flush_traffic)
    assert render(view) =~ "traffic-999999"

    view |> element(~s(nav a[href="/?tab=accounts"])) |> render_click()
    assert render(view) =~ ~s(value="1555")
  end

  test "live traffic can be filtered, held and opened" do
    {:ok, view, _html} = live(authed_conn(), "/?tab=traffic")

    stanza = fn seq, dir, tag, attrs ->
      node = %{
        "tag" => tag,
        "attrs" => attrs,
        "children" => [
          %{"tag" => "enc", "attrs" => %{"v" => "2"}, "content_b64" => Base.encode64("secret")}
        ]
      }

      send(view.pid, {
        :stanza,
        %{seq: seq, dir: dir, tag: tag, jid: "15550001@s.whatsapp.net", bytes: 10, node: node}
      })
    end

    stanza.(900_001, :in, "zz-message", %{"id" => "FIND-ME", "note" => "<b>"})
    stanza.(900_002, :out, "zz-iq", %{"id" => "OTHER"})
    send(view.pid, :flush_traffic)
    assert has_element?(view, "#traffic-900001")
    assert has_element?(view, "#traffic-900002")

    view |> element(~s(a.pw-filter[href="/?dir=in&tab=traffic&type=all"])) |> render_click()
    assert has_element?(view, "#traffic-900001")
    refute has_element?(view, "#traffic-900002")

    view |> form("#traffic-search", %{q: "other"}) |> render_change()
    refute has_element?(view, "#traffic-900001")
    view |> form("#traffic-search", %{q: "find-me"}) |> render_change()

    html = view |> element("#traffic-900001") |> render_click()
    assert html =~ "6 B of binary data"
    assert html =~ "&lt;b&gt;"
    refute html =~ "secret"

    # Rows wait while the pointer is over the list, then appear together.
    view |> form("#traffic-search", %{q: ""}) |> render_change()
    view |> element("#traffic") |> render_hook("hold_traffic", %{held: true})
    stanza.(900_003, :in, "zz-message", %{})
    send(view.pid, :flush_traffic)
    refute has_element?(view, "#traffic-900003")
    assert render(view) =~ "Held, "
    view |> element("#traffic") |> render_hook("hold_traffic", %{held: false})
    assert has_element?(view, "#traffic-900003")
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
    html = view |> element(~s(a.pw-filter[href="/?level=error&tab=console"])) |> render_click()
    assert html =~ "console-test-error"
    refute html =~ "console-test-line"

    # search filter
    view |> element(~s(a.pw-filter[href="/?level=all&tab=console"])) |> render_click()
    view |> form("form[phx-change=search_logs]", %{q: "console-test-error"}) |> render_change()
    assert render(view) =~ "console-test-error"
  end

  test "account and group deletion flow via confirmation modal" do
    acct = WA.Core.Accounts.ensure_account("15559990001")
    phone = acct.phone
    {:ok, grp} = WA.Features.Groups.create("15559990001@s.whatsapp.net", "UITestGroup", [], %{})
    group_jid = grp["jid"]

    {:ok, view, _html} = live(authed_conn(), "/?tab=accounts&account=#{acct.lid_user}")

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
    refute render(view) =~ "+#{phone}"

    # Delete group
    view |> element(~s(nav a[href="/?tab=groups"])) |> render_click()
    assert render(view) =~ "UITestGroup"
    view |> element("a.pw-group-row", "UITestGroup") |> render_click()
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
