defmodule WA.Session.IQ.Misc do

  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Codec
  ## ── fbid:devices ──────────────────────────────────────────────────────

  def handle_fbid_devices_iq(state, node, child) do
    users =
      case child["tag"] do
        "users" -> Codec.children(child) |> Enum.filter(&(&1["tag"] == "user"))
        _ -> []
      end

    user_nodes =
      Enum.map(users, fn user ->
        jid = attr(user, "jid") || ""

        case account_for(jid) do
          nil ->
            Codec.node("user", %{"jid" => jid}, [
              Codec.node("devices", %{"dhash" => ""}, [])
            ])

          account ->
            devices =
              for {idx, _d} <- Enum.sort(account.devices || %{}) do
                Codec.node("device", %{"id" => Integer.to_string(idx)})
              end

            dhash = Integer.to_string(length(devices)) <> ":" <> Integer.to_string(account.lid_user)

            Codec.node("user", %{"jid" => jid}, [
              Codec.node("devices", %{"dhash" => dhash}, devices)
            ])
        end
      end)

    {:ok, push_iq_result(state, node, [Codec.node("users", %{}, user_nodes)])}
  end

  defp account_for(jid) do
    case String.split(jid, "@", parts: 2) do
      [user, "lid"] -> Accounts.get_account_by_lid(user |> String.split(":") |> hd())
      [user, _server] -> Accounts.get_account(phone_part(user))
      _ -> nil
    end
  end
end
