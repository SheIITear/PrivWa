defmodule WA.Session.Provisioning do

  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Core.Store
  alias WA.Session.Privacy

  @doc """
  Push the account's current metadata state to a just-logged-in companion of a
  simulated-primary account. Skipped for device 0 and for accounts with a real
  registered primary (device 0), where the primary itself provisions companions.
  """
  def provision(state) do
    phone = state.phone || phone_part(state.jid || "")

    if companion?(state.jid) and not real_primary?(phone) do
      own_pn = Accounts.phone_jid(phone)
      now = Integer.to_string(System.system_time(:second))
      to = state.jid
      base = %{"id" => "prov-" <> random_suffix(), "from" => own_pn, "to" => to, "t" => now}

      state = push(state, Map.put(base, "type", "account_sync"), account_sync_children(phone))
      state = push(state, Map.put(base, "type", "contacts"), contacts_children())
      state = push(state, Map.put(base, "type", "disappearing_mode"), disappearing_children(phone))
      status_about_notifications(state, base, phone)
    else
      state
    end
  end

  defp companion?(jid) when is_binary(jid) do
    case String.split(jid, "@", parts: 2) do
      [user_dev, _] ->
        case String.split(user_dev, ":", parts: 2) do
          [_u, idx] ->
            case Integer.parse(idx) do
              {n, _} when n > 0 -> true
              _ -> false
            end

          _ ->
            false
        end

      _ ->
        false
    end
  end

  defp companion?(_), do: false

  defp real_primary?(phone) do
    case Accounts.get_account(phone) do
      %{devices: devices} ->
        case Map.get(devices, 0) do
          %{"identity_pub" => pub} when is_binary(pub) and pub != "" -> true
          %{"registered" => true} -> true
          _ -> false
        end

      _ ->
        false
    end
  end

  defp push(state, attrs, children) do
    push_out(state, Codec.node("notification", attrs, children))
  end

  ## ── account_sync children ────────────────────────────────────────────

  defp account_sync_children(phone) do
    account = Accounts.get_account(phone)

    children = [Codec.node("privacy", %{}, privacy_categories(phone))]

    children =
      case Privacy.status_text(phone) do
        text when is_binary(text) and text != "" ->
          children ++
            [
              Codec.node("text_status", %{
                "action" => "set",
                "text" => text,
                "ephemeral_duration_sec" => "0",
                "last_update_time" => to_string(System.system_time(:second))
              })
            ]

        _ ->
          children
      end

    children =
      children ++
        [
          Codec.node("disappearing_mode", %{
            "action" => "set",
            "duration" => Integer.to_string(Privacy.disappearing_seconds(phone)),
            "t" => Integer.to_string(System.system_time(:second))
          })
        ]

    children =
      case blocklist_entries(phone) do
        [] ->
          children

        entries ->
          dhash = blocklist_dhash(entries)

          items =
            Enum.map(entries, fn e ->
              %{"jid" => e["jid"], "action" => "block"}
              |> maybe_attr("username", e["username"])
              |> then(&Codec.node("item", &1))
            end)

          children ++
            [Codec.node("blocklist", %{"action" => "modify", "dhash" => dhash}, items)]
      end

    children =
      case tos_notices(phone) do
        [] -> children
        notices -> children ++ [Codec.node("tos", %{}, notices)]
      end

    case account do
      nil -> children
      _ -> children ++ [devices_child(account)]
    end
  end

  defp privacy_categories(phone) do
    Privacy.privacy_settings(phone)
    |> Enum.map(fn {name, value} -> Codec.node("category", %{"name" => name, "value" => value}) end)
  end

  defp devices_child(account) do
    {pn_devices, _lid_devices} = WA.Core.Devices.device_lists(account)

    nodes =
      Enum.map(pn_devices, fn jid ->
        idx = device_index(jid)

        attrs =
          if idx == 0,
            do: %{"jid" => jid},
            else: %{"jid" => jid, "key-index" => Integer.to_string(idx)}

        Codec.node("device", attrs)
      end)

    Codec.node("devices", %{"dhash" => WA.Core.Devices.participant_list_hash_v2(pn_devices)}, nodes)
  end

  defp device_index(jid) do
    [user_dev | _] = String.split(jid, "@", parts: 2)

    case String.split(user_dev, ":", parts: 2) do
      [_u, idx] ->
        case Integer.parse(idx) do
          {n, _} -> n
          :error -> 0
        end

      _ ->
        0
    end
  end

  defp blocklist_entries(phone) do
    Store.get(:config, "blocklist:" <> phone) || []
  end

  defp blocklist_dhash(entries) do
    joined = entries |> Enum.map(& &1["jid"]) |> Enum.sort() |> Enum.join(",")
    <<head::binary-size(6), _::binary>> = :crypto.hash(:sha256, joined)
    "2:" <> Base.encode64(head, padding: false)
  end

  defp tos_notices(phone) do
    prefix = "tos:" <> phone <> ":"

    Store.all(:config)
    |> Enum.filter(fn {k, _} -> String.starts_with?(k, prefix) end)
    |> Enum.map(fn {k, stage} ->
      Codec.node("notice", %{"id" => String.replace_prefix(k, prefix, ""), "stage" => to_string(stage)})
    end)
  end

  ## ── contacts / disappearing_mode children ────────────────────────────

  defp contacts_children do
    # A primary pushes <sync after=.../> to trigger a usync contacts pull,
    # which the server already serves against its account registry.
    [Codec.node("sync", %{"after" => "0"})]
  end

  defp disappearing_children(phone) do
    [
      Codec.node("disappearing_mode", %{
        "duration" => Integer.to_string(Privacy.disappearing_seconds(phone)),
        "t" => Integer.to_string(System.system_time(:second))
      })
    ]
  end

  # A primary pushes <notification type="status" from=<contact>><set>text</set>
  # for contacts that have an "About" text. Reproduce that from server-side
  # status state (metadata only, no keys).
  defp status_about_notifications(state, base, phone) do
    Accounts.list_accounts()
    |> Enum.reject(&(&1.phone == phone))
    |> Enum.filter(fn a ->
      case Privacy.status_text(a.phone) do
        text when is_binary(text) and text != "" -> true
        _ -> false
      end
    end)
    |> Enum.take(50)
    |> Enum.reduce(state, fn a, acc ->
      text = Privacy.status_text(a.phone)
      attrs = base |> Map.put("type", "status") |> Map.put("from", Accounts.phone_jid(a.phone))
      push(acc, attrs, [Codec.text_node("set", %{}, text)])
    end)
  end
end
