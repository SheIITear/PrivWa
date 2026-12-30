defmodule WA.Session.MEX.Privacy do
  @moduledoc """
  MEX operations for privacy settings, the text status list and username
  set/get/availability/PIN.
  """

  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Core.Store
  alias WA.Session.Privacy

  ## ── MEX operations: privacy, status text, usernames ──────────────────

  @mex_privacy_get_settings "29205276772462415"
  @mex_privacy_get_lists "26806428515612550"
  @mex_text_status_list "24072923595647473"
  @mex_online_or_last_status "30009188932019998"
  @mex_set_username "25757341163897635"
  @mex_get_username "25347099718279209"
  @mex_username_availability "26122779627399568"
  @mex_set_username_key "9749436995157074"

  def mex_dispatch(query_id, vars, state) do
    phone = state.phone || phone_part(state.jid || "")

    cond do
      query_id == @mex_privacy_get_settings ->
        jids =
          (get_in(vars, ["input", "query_input"]) || [])
          |> Enum.map(fn x -> x["jid"] end)
          |> Enum.reject(&is_nil/1)

        jids = if jids == [], do: [state.jid], else: jids

        users =
          Enum.map(jids, fn jid ->
            p = if jid == state.jid, do: phone, else: phone_part(jid)

            settings =
              p
              |> Privacy.privacy_settings()
              |> Enum.map(fn {feature, setting} -> %{"feature" => feature, "setting" => setting} end)

            %{
              "__typename" => "User",
              "id" => jid,
              "privacy_settings" => %{"settings" => settings}
            }
          end)

        %{"xwa2_fetch_wa_users" => users}

      query_id == @mex_privacy_get_lists ->
        jids =
          (get_in(vars, ["input", "query_input"]) || [])
          |> Enum.map(fn x -> x["jid"] end)
          |> Enum.reject(&is_nil/1)

        jids = if jids == [], do: [state.jid], else: jids

        users =
          Enum.map(jids, fn jid ->
            %{
              "__typename" => "User",
              "id" => jid,
              "privacy_contact_list" => %{"contacts" => [], "dhash" => ""}
            }
          end)

        %{"xwa2_fetch_wa_users" => users}

      query_id == @mex_text_status_list ->
        accounts =
          Accounts.list_accounts()
          |> Enum.filter(fn a -> is_binary(Privacy.status_text(a.phone)) and Privacy.status_text(a.phone) != "" end)
          |> Enum.map(fn a ->
            %{
              "jid" => Accounts.phone_jid(a.phone),
              "text" => Privacy.status_text(a.phone),
              "last_update_time" => System.system_time(:second),
              "ephemeral_duration_sec" => "0",
              "emoji" => %{"content" => ""}
            }
          end)

        %{"xwa2_text_status_list" => accounts}

      query_id == @mex_online_or_last_status ->
        %{"xwa2_presence_data_platform_get_online_or_last_status" => %{"presences" => []}}

      query_id == @mex_set_username ->
        uname = extract_username(vars["input"])

        lid = case Accounts.get_account(phone) do
          %{lid_user: lid_user} -> Integer.to_string(lid_user) <> "@lid"
          _ -> ""
        end

        if is_binary(uname) and uname != "" do
          Privacy.set_username(phone, uname)

          _ =
            Privacy.notify_mex(state, phone, "UsernameSetNotification", %{
              "xwa2_notify_username_on_change" => %{"username" => uname, "lid" => lid}
            })
        else
          Privacy.remove_username(phone)

          _ =
            Privacy.notify_mex(state, phone, "UsernameDeleteNotification", %{
              "xwa2_notify_username_delete" => %{"lid" => lid}
            })
        end

        %{"xwa2_username_set" => %{"result" => "SUCCESS"}}

      query_id == @mex_get_username ->
        uname = Privacy.username(phone) || ""

        %{
          "xwa2_username_get" => %{
            "username_info" => %{
              "username" => uname,
              "state" => if(uname != "", do: "active", else: "none"),
              "pin" => ""
            }
          }
        }

      query_id == @mex_username_availability ->
        uname = extract_username(vars["input"])
        owner = uname && Privacy.username_owner(uname)

        result =
          cond do
            not is_binary(uname) or uname == "" -> "INVALID"
            owner == nil or owner == phone -> "AVAILABLE"
            true -> "TAKEN"
          end

        %{"xwa2_username_check" => %{"result" => result, "suggestions" => ""}}

      query_id == @mex_set_username_key ->
        pin = extract_username(vars["pin"])
        if is_binary(pin), do: Store.put(:config, "username_pin:" <> phone, pin)
        %{"xwa2_username_pin_set" => %{"result" => "SUCCESS"}}

      true ->
        nil
    end
  end

  defp extract_username(nil), do: nil

  defp extract_username(value) when is_binary(value) do
    trimmed = String.trim(value)

    if String.starts_with?(trimmed, "{") do
      case JSON.decode(trimmed) do
        {:ok, %{"username" => u}} when is_binary(u) -> u
        _ -> trimmed
      end
    else
      trimmed
    end
  end

  defp extract_username(%{"username" => u}) when is_binary(u), do: u
  defp extract_username(_), do: nil
end
