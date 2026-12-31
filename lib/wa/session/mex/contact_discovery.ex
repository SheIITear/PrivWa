defmodule WA.Session.MEX.ContactDiscovery do
  @moduledoc """
  MEX `ContactDiscovery` (`29259231387032955`): WA Web uses this for phone-number
  search (`web_mex_contact_discovery_enabled`), e.g. New chat / Add group members
  for numbers not already in contacts. A typed-empty `results: []` makes lookups
  fail with `type: "failed"`, so answer from the account store.
  """

  alias WA.Core.Accounts

  @query_id "29259231387032955"

  def handles?(query_id), do: query_id == @query_id

  def response(vars) do
    contacts = get_in(vars, ["input", "contacts"]) || []

    results =
      contacts
      |> Enum.map(&result_for/1)
      |> Enum.reject(&is_nil/1)

    %{
      "xwa2_contact_discovery" => %{
        "results" => results,
        "retry_after_seconds" => 0
      }
    }
  end

  defp result_for(%{"phone" => phone}) when is_map(phone) do
    raw_pn = phone["raw_pn"]

    if is_binary(raw_pn) and raw_pn != "" do
      digits = WA.Core.Ids.digits_only(raw_pn)
      account = Accounts.get_account(digits)

      {lid, status} =
        case account do
          %{lid_user: lid_user} when not is_nil(lid_user) ->
            {Integer.to_string(lid_user) <> "@lid", "IN"}

          nil ->
            {nil, "OUT"}

          _ ->
            {nil, "IN"}
        end

      %{
        "lid" => lid,
        "failed" => false,
        "non_e2ee_account_type" => nil,
        "detail" => %{
          "__typename" => "XWA2PhoneDiscoveryOutput",
          "raw_pn" => raw_pn,
          "normalized_phone" => "+" <> digits,
          "phone_status" => status
        }
      }
    end
  end

  # Username lookups are not backed by a user directory here.
  defp result_for(%{"username" => %{"raw_un" => raw_un}}) when is_binary(raw_un) do
    %{
      "lid" => nil,
      "failed" => false,
      "non_e2ee_account_type" => nil,
      "detail" => %{
        "__typename" => "XWA2UsernameDiscoveryOutput",
        "raw_un" => raw_un,
        "display_username" => raw_un,
        "username_status" => "OUT",
        "error" => nil
      }
    }
  end

  defp result_for(_), do: nil
end
