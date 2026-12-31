defmodule WA.ContactDiscoveryTest do
  use ExUnit.Case, async: true

  alias WA.Session.MEX.ContactDiscovery

  test "unknown phone numbers are reported as OUT, not dropped" do
    out =
      ContactDiscovery.response(%{
        "input" => %{"contacts" => [%{"phone" => %{"raw_pn" => "+19999990001"}}]}
      })

    assert %{"xwa2_contact_discovery" => %{"results" => [r], "retry_after_seconds" => 0}} = out
    assert r["failed"] == false
    assert r["detail"]["phone_status"] == "OUT"
    assert r["detail"]["raw_pn"] == "+19999990001"
  end

  test "username lookups return a typed result" do
    out =
      ContactDiscovery.response(%{
        "input" => %{"contacts" => [%{"username" => %{"raw_un" => "someone"}}]}
      })

    assert %{"xwa2_contact_discovery" => %{"results" => [r]}} = out
    assert r["detail"]["__typename"] == "XWA2UsernameDiscoveryOutput"
  end
end
