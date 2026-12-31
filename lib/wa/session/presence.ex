defmodule WA.Session.Presence do
  @moduledoc """
  Presence handling: subscription table + presence state (ETS), subscription
  replies, availability broadcasts to subscribers, and notification relay.
  """

  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Features.Groups
  def handle_node(state, node), do: handle_presence(state, node)

  defp handle_presence(state, node) do
    type = attr(node, "type")
    to = attr(node, "to")

    cond do
      type in ["subscribe", "unsubscribe"] and is_binary(to) and to != "" ->
        handle_presence_subscription(state, type, to)

      type in ["available", "unavailable"] ->
        handle_presence_update(state, node, type)

      true ->
        relay_presence(state, node, to)
    end
  end

  defp handle_presence_subscription(state, type, to) do
    target = Groups.canonical_user(to)
    subscriber = state.jid

    if type == "subscribe" do
      :ets.insert(:wa_presence_subs, {target, subscriber})
      {p_type, t} = presence_of(target)

      node =
        presence_for(target, subscriber, p_type, t) ||
          presence_for(target, subscriber, "unavailable", t)

      # Reply directly to the subscribing session (deliver_one would skip self).
      {:ok, push_out(state, node)}
    else
      :ets.delete_object(:wa_presence_subs, {target, subscriber})
      {:ok, state}
    end
  end

  defp handle_presence_update(state, node, type) do
    sender_user = Groups.canonical_user(state.jid)
    now = System.system_time(:second)
    :ets.insert(:wa_presence_state, {sender_user, type == "available", now})

    state =
      case attr(node, "name") do
        name when is_binary(name) and name != "" ->
          phone = state.phone || phone_part(state.jid)
          :ok = WA.Session.Privacy.set_push_name(phone, name)
          %{state | push_name: name}

        _ ->
          state
      end

    # Broadcast to subscribed devices (each subscriber's view is gated by the
    # sender's last-seen / online privacy settings).
    state =
      :wa_presence_subs
      |> :ets.lookup(sender_user)
      |> Enum.map(&elem(&1, 1))
      |> Enum.uniq()
      |> Enum.reduce(state, fn sub_dev, acc ->
        case presence_for(sender_user, sub_dev, type, now) do
          nil -> acc
          pnode -> elem(deliver_one(acc, pnode, sub_dev), 1)
        end
      end)

    # Multi-device sync to our own other devices.
    relay_presence(state, node, nil)
  end

  defp presence_for(target_user, to_dev, type, t, name \\ nil) do
    target_phone = phone_of(target_user)

    last_visible? =
      target_phone == nil or WA.Session.Privacy.visible?(target_phone, "last", to_dev)

    online_visible? =
      type != "available" or target_phone == nil or
        WA.Session.Privacy.visible?(target_phone, "online", to_dev)

    cond do
      not online_visible? ->
        nil

      true ->
        attrs =
          %{
            "from" => presence_from_jid(target_user),
            "to" => to_dev,
            "type" => type,
            "t" => Integer.to_string(t)
          }
          |> then(fn a ->
            if type == "unavailable" do
              Map.put(a, "last", if(last_visible?, do: Integer.to_string(t), else: "deny"))
            else
              a
            end
          end)
          |> maybe_attr(
            "name",
            name || (target_phone && WA.Session.Privacy.push_name(target_phone))
          )

        children = if type == "unavailable" and last_visible?, do: [last_seen_node(t)], else: []
        %{"tag" => "presence", "attrs" => attrs, "children" => children}
    end
  end

  defp phone_of(user_jid) when is_binary(user_jid) do
    cond do
      WA.Core.JID.lid?(user_jid) ->
        lid_user = user_jid |> String.split("@", parts: 2) |> hd() |> String.split(":") |> hd()

        case WA.Core.Accounts.get_account_by_lid(lid_user) do
          %{phone: p} -> to_string(p)
          _ -> nil
        end

      true ->
        p = phone_part(user_jid)
        if p != "" and WA.Core.Accounts.get_account(p) != nil, do: p, else: nil
    end
  end

  # WA Web's presence parser (`WASmaxPresenceServerUpdateRPC`) requires `from`
  # to be a LID user JID (or a group JID with count). Send `<lid_user>@lid`.
  defp presence_from_jid(jid) when is_binary(jid) do
    cond do
      WA.Core.JID.lid?(jid) or WA.Core.JID.group?(jid) ->
        jid

      true ->
        case WA.Core.Accounts.get_account(phone_part(jid)) do
          %{lid_user: lid} when not is_nil(lid) -> Integer.to_string(lid) <> "@lid"
          _ -> jid
        end
    end
  end

  defp presence_from_jid(jid), do: jid

  defp phone_of(_), do: nil

  defp relay_presence(state, node, to) do
    targets =
      case to do
        nil -> [state.jid, state.lid] |> Enum.reject(&is_nil/1)
        to -> expand_target(to)
      end

    sender = state.jid || ""
    now = Integer.to_string(System.system_time(:second))

    {:ok, acc} =
      Enum.reduce(targets, {:ok, state}, fn target, {:ok, acc} ->
        attrs =
          (node["attrs"] || %{})
          |> Map.put("from", presence_from_jid(sender))
          |> Map.put("to", target)
          |> Map.put("t", now)

        {:ok, acc} = deliver_one(acc, node |> Map.put("attrs", attrs), target)
        {:ok, acc}
      end)

    {:ok, acc}
  end

  defp presence_of(target_user_jid) do
    now = System.system_time(:second)

    case :ets.lookup(:wa_presence_state, target_user_jid) do
      [{_, available?, t}] ->
        {if(available?, do: "available", else: "unavailable"), t}

      [] ->
        online? =
          target_user_jid
          |> Groups.device_jids_for_user()
          |> Enum.any?(fn dev -> Registry.lookup(WA.SessionRegistry, {:jid, dev}) != [] end)

        {if(online?, do: "available", else: "unavailable"), now}
    end
  end

  def mark_presence_available(device_jid) do
    user = Groups.canonical_user(device_jid)
    now = System.system_time(:second)
    :ets.insert(:wa_presence_state, {user, true, now})

    :wa_presence_subs
    |> :ets.lookup(user)
    |> Enum.map(&elem(&1, 1))
    |> Enum.uniq()
    |> Enum.each(fn sub_dev -> push_presence_to_device(sub_dev, user, "available", now) end)

    :ok
  end

  def broadcast_presence_unavailable(state) do
    user = Groups.canonical_user(state.jid)
    now = System.system_time(:second)
    :ets.insert(:wa_presence_state, {user, false, now})

    :wa_presence_subs
    |> :ets.lookup(user)
    |> Enum.map(&elem(&1, 1))
    |> Enum.uniq()
    |> Enum.each(fn sub_dev -> push_presence_to_device(sub_dev, user, "unavailable", now) end)

    :ok
  end

  defp push_presence_to_device(dev_jid, from, type, t) do
    node = presence_for(from, dev_jid, type, t)

    Registry.lookup(WA.SessionRegistry, {:jid, dev_jid})
    |> Enum.map(&elem(&1, 0))
    |> Enum.filter(&(&1 != self()))
    |> Enum.each(fn pid -> if node, do: WA.Session.deliver(pid, node) end)
  end

  # <last seen="unix_seconds"/> child carried by unavailable presence (the
  # default "last seen" privacy is "all", so the timestamp is visible).
  defp last_seen_node(t) do
    Codec.node("last", %{"seen" => Integer.to_string(t)})
  end

  def relay_notification(state, node, to) do
    sender = state.jid || ""
    now = Integer.to_string(System.system_time(:second))

    {:ok, acc} =
      Enum.reduce(expand_target(to), {:ok, state}, fn target, {:ok, acc} ->
        attrs =
          (node["attrs"] || %{})
          |> Map.put("from", sender)
          |> Map.put("to", target)
          |> Map.put("t", now)

        {:ok, acc} = deliver_one(acc, node |> Map.put("attrs", attrs), target)
        {:ok, acc}
      end)

    {:ok, acc}
  end
end
