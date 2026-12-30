defmodule WA.Core.Devices do

  require Logger

  alias WA.Core.Accounts

  alias WA.Codec
  def participant_list_hash_v2(device_jids) do
    joined =
      device_jids
      |> Enum.map(&ad_form/1)
      |> Enum.sort()
      |> Enum.join()

    <<head::binary-size(6), _::binary>> = :crypto.hash(:sha256, joined)
    "2:" <> Base.encode64(head, padding: false)
  end

  def ad_form(jid) do
    [user_dev, server] = String.split(jid, "@", parts: 2)

    {user, device} =
      case String.split(user_dev, ":", parts: 2) do
        [u, d] -> {u, d}
        [u] -> {u, "0"}
      end

    "#{user}.0:#{device}@#{server}"
  end

  @doc "`{pn_device_jids, lid_device_jids}` for an account (sorted by index)."
  def device_lists(account) do
    pn = for {idx, _} <- Enum.sort(account.devices || %{}), do: Accounts.device_jid(account.phone, idx)
    lid = for {idx, _} <- Enum.sort(account.devices || %{}), do: Accounts.lid_jid(account.lid_user, idx)
    {pn, lid}
  end

  @doc "Send device-list notifications after `device` was added to its account."
  def notify_added(device), do: notify_change(device, :add)

  @doc "Send device-list notifications after `device` was removed from its account."
  def notify_removed(device), do: notify_change(device, :remove)

  defp notify_change(device, action) do
    phone = device["phone"]

    case Accounts.get_account(phone) do
      nil ->
        :ok

      account ->
        {pn_devices, lid_devices} = device_lists(account)
        pn_hash = participant_list_hash_v2(pn_devices)
        lid_hash = participant_list_hash_v2(lid_devices)
        now = Integer.to_string(System.system_time(:second))
        own_pn = Accounts.phone_jid(phone)
        own_lid = Integer.to_string(account.lid_user) <> "@lid"
        tag = if action == :add, do: "add", else: "remove"

        key_index_node =
          case Accounts.get_account(phone) do
            nil -> nil
            acc -> WA.Session.IQ.key_index_list_node(acc)
          end

        # Own other devices: account_sync with the full new device list.
        own_notif = fn dev_jid ->
          Codec.node(
            "notification",
            %{
              "id" => "dev-" <> random_suffix(),
              "type" => "account_sync",
              "from" => own_pn,
              "to" => dev_jid,
              "t" => now
            },
            [
              Codec.node(
                "devices",
                %{"dhash" => pn_hash},
                Enum.map(pn_devices, fn dev_jid ->
                  attrs =
                    %{"jid" => dev_jid}
                    |> then(fn a ->
                      case device_index(dev_jid) do
                        0 -> a
                        idx -> Map.put(a, "key-index", Integer.to_string(idx))
                      end
                    end)

                  Codec.node("device", attrs)
                end) ++ List.wrap(key_index_node)
              )
            ]
          )
        end

        # Everyone else's devices: incremental device-list change.
        other_notif = fn dev_jid ->
          change_children =
            [Codec.node("device", %{"jid" => device["jid"], "lid" => device["lid"]})] ++
              List.wrap(key_index_node)

          change =
            Codec.node(
              tag,
              %{"device_hash" => pn_hash, "device_lid_hash" => lid_hash},
              change_children
            )

          Codec.node(
            "notification",
            %{
              "id" => "dev-" <> random_suffix(),
              "type" => "devices",
              "from" => own_pn,
              "lid" => own_lid,
              "to" => dev_jid,
              "t" => now
            },
            [change]
          )
        end

        own_devices = pn_devices ++ lid_devices

        all_device_jids()
        |> Enum.uniq()
        |> Enum.each(fn dev_jid ->
          cond do
            dev_jid in own_devices ->
              push(dev_jid, own_notif.(dev_jid))

            dev_jid == device["jid"] ->
              :ok

            true ->
              push(dev_jid, other_notif.(dev_jid))
          end
        end)

        Logger.info("Devices: notified #{action} of #{device["jid"]} (hash #{pn_hash})")
        :ok
    end
  end

  defp device_index(dev_jid) do
    [user_dev | _] = String.split(dev_jid, "@", parts: 2)

    case String.split(user_dev, ":", parts: 2) do
      [_user, idx] ->
        case Integer.parse(idx) do
          {n, _} -> n
          :error -> 0
        end

      _ ->
        0
    end
  end

  defp push(device_jid, node) do
    pids =
      Registry.lookup(WA.SessionRegistry, {:jid, device_jid})
      |> Enum.map(&elem(&1, 0))
      |> Enum.filter(&(&1 != self()))

    case pids do
      [] ->
        _ = WA.Core.Store.enqueue(device_jid, node)
        :ok

      _ ->
        Enum.each(pids, &WA.Session.deliver(&1, node))
    end
  end

  defp all_device_jids do
    Accounts.list_accounts()
    |> Enum.flat_map(fn a -> Enum.map(a.devices || [], & &1["jid"]) end)
  end

  @doc "Remove a companion device from its account (management/test helper)."
  def remove(jid) do
    case Accounts.remove_device(jid) do
      {:ok, device} ->
        notify_removed(device)

        # Disconnect any live session for the removed device.
        Registry.lookup(WA.SessionRegistry, {:jid, jid})
        |> Enum.map(&elem(&1, 0))
        |> Enum.each(&GenServer.cast(&1, :replaced))

        {:ok, device}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp random_suffix do
    Integer.to_string(System.unique_integer([:positive]))
  end
end
