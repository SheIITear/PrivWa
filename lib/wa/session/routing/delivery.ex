defmodule WA.Session.Routing.Delivery do
  @moduledoc """
  Per-device delivery construction and offline queue draining: addressing
  domain tracking, `delivered`/DSM stanza building and ephemeral expiry.
  """

  import WA.Core.JID, only: [is_group_jid: 1]
  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Store
  alias WA.Features.Groups

  @addr_table :wa_addr_domain

  def record_addressing(sender_device_jid, target_device_jids) do
    sender = canonical_device_jid(sender_device_jid)

    Enum.each(target_device_jids, fn target ->
      target_canon = canonical_device_jid(target)

      with key when key != nil <- pair_key(sender, target_canon) do
        domain = if WA.Core.JID.lid?(target), do: :lid, else: :pn
        # First delivery between the pair establishes the session domain;
        # later stanzas (addressed in either domain) must not overwrite it.
        :ets.insert_new(@addr_table, {key, domain})
      end
    end)
  end

  defp delivery_domain(sender_device_jid, recipient_device_jid) do
    default = if WA.Core.JID.lid?(recipient_device_jid), do: :lid, else: :pn

    case pair_key(canonical_device_jid(sender_device_jid), canonical_device_jid(recipient_device_jid)) do
      nil ->
        default

      key ->
        case :ets.lookup(@addr_table, key) do
          [{_, domain}] -> domain
          [] -> default
        end
    end
  end

  defp pair_key(a, b) when is_binary(a) and is_binary(b) and a != b do
    if a < b, do: {a, b}, else: {b, a}
  end

  defp pair_key(_a, _b), do: nil

  # Whether a sender device JID and a recipient device JID belong to the same
  # account (primary <-> companion), compared in canonical PN form.
  defp same_account_device?(sender_jid, recipient_jid) do
    case {canonical_device_jid(sender_jid), canonical_device_jid(recipient_jid)} do
      {a, b} when is_binary(a) and is_binary(b) ->
        phone_part(a) == phone_part(b)
      _ ->
        false
    end
  end

  # Normalize any device JID (PN or LID) to the PN device-JID form so the two
  # domains address the same ETS key.
  defp canonical_device_jid(jid) when is_binary(jid) do
    case String.split(jid, "@", parts: 2) do
      [user_dev, "lid"] ->
        {lid_user, idx} =
          case String.split(user_dev, ":", parts: 2) do
            [u, i] -> {u, i}
            [u] -> {u, "0"}
          end

        case {Accounts.get_account_by_lid(lid_user), Integer.parse(idx)} do
          {account, {n, _}} when is_map(account) -> Accounts.device_jid(account.phone, n)
          _ -> jid
        end

      _ ->
        jid
    end
  end

  defp canonical_device_jid(jid), do: jid

  defp push_name_of(state) do
    phone = state.phone || phone_part(state.jid || "")
    state.push_name || WA.Session.Privacy.push_name(phone)
  end

  def build_delivered(state, node, participants, device_jid) do
    sender_pn = strip_device(state.jid || "")
    sender_lid = if is_binary(state.lid), do: strip_device(state.lid)
    same_account? = same_account_device?(state.jid, device_jid)

    sender =
      case delivery_domain(state.jid, device_jid) do
        :lid when is_binary(sender_lid) ->
          if same_account? and WA.Core.JID.device?(state.lid || ""), do: state.lid, else: sender_lid

        _ ->
          if same_account? and WA.Core.JID.device?(state.jid || ""), do: state.jid, else: sender_pn
      end

    now = Integer.to_string(System.system_time(:second))

    case node["tag"] do
      "message" ->
        attrs =
          %{
            "id" => attr(node, "id") || "",
            "type" => attr(node, "type") || "text",
            "from" => sender,
            "to" => device_jid,
            "t" => now
          }
          |> maybe_attr("sender_pn", if(sender == sender_lid, do: sender_pn, else: nil))
          |> maybe_attr("sender_lid", if(sender == sender_pn, do: sender_lid, else: nil))
          |> maybe_attr("addressing_mode", if(sender == sender_lid, do: "lid", else: nil))
          |> maybe_attr("notify", push_name_of(state))
          |> maybe_attr("category", attr(node, "category"))
          |> maybe_attr("push_priority", attr(node, "push_priority"))
          |> maybe_attr("recipient", if(same_account?, do: strip_device(attr(node, "to") || ""), else: nil))
          |> maybe_attr("peer_recipient_pn", if(same_account?, do: attr(node, "peer_recipient_pn"), else: nil))
          |> maybe_attr("peer_recipient_lid", if(same_account?, do: attr(node, "peer_recipient_lid"), else: nil))

        children =
          case participants do
            nil ->
              # Already a per-device stanza (e.g. a plain <message><enc/></message>).
              node
              |> Map.get("children", [])
              |> Enum.reject(&(&1["tag"] == "participants"))

            p ->
              to_node = Enum.find(Codec.children(p), &(&1["tag"] == "to" and attr(&1, "jid") == device_jid))

              enc_children =
                cond do
                  to_node ->
                    Codec.children(to_node)

                  attr(node, "to") == device_jid ->
                    # Device 0 addressed via the stanza's top-level `<enc>`.
                    node
                    |> Map.get("children", [])
                    |> Enum.filter(&(&1["tag"] == "enc"))

                  true ->
                    []
                end

              extras =
                node
                |> Map.get("children", [])
                |> Enum.filter(&(&1["tag"] in ["device-identity"]))

              enc_children ++ extras
          end

        %{"tag" => "message", "attrs" => attrs, "children" => children}

      _ ->
        is_group_receipt = is_group_jid(attr(node, "to") || "")

        attrs =
          (node["attrs"] || %{})
          |> Map.put("from", if(is_group_receipt, do: attr(node, "to"), else: sender))
          |> Map.put("to", device_jid)
          |> Map.put("t", now)
          |> then(fn a ->
            if is_group_receipt do
              member = if is_binary(sender) and sender != "", do: strip_device(sender)
              if is_binary(member) and member != "", do: Map.put(a, "participant", member), else: a
            else
              a
            end
          end)

        attrs =
          if attr(node, "type") == "retry" and not Map.has_key?(attrs, "recipient") do
            peer =
              cond do
                is_group_receipt -> attr(node, "to")
                true ->
                  p = if is_binary(sender) and sender != "", do: strip_device(sender)
                  if is_binary(p) and p != "", do: p, else: nil
              end

            if is_binary(peer) and peer != "", do: Map.put(attrs, "recipient", peer), else: attrs
          else
            attrs
          end

        node |> Map.put("attrs", attrs)
    end
  end

  def drain_queue(state) do
    jids = [state.jid, state.lid] |> Enum.reject(&is_nil/1)

    state =
      Enum.reduce(jids, state, fn jid, acc ->
        case Store.take_queue(jid) do
          [] ->
            acc

          items ->
            {live, expired} = Enum.split_with(items, &(not ephemeral_expired?(&1)))

            if expired != [] do
              Logger.info(
                "Session #{acc.conn_id}: dropped #{length(expired)} expired ephemeral queued stanzas for #{jid}"
              )
            end

            Logger.info("Session #{acc.conn_id}: draining #{length(live)} queued stanzas for #{jid}")
            Enum.reduce(live, acc, fn node, a -> push_out(a, node) end)
        end
      end)

    {:ok, state}
  end

  # Server-side ephemeral enforcement for undelivered messages: a queued
  # group message whose group has a disappearing timer is dropped once the
  # timer elapsed. Message content is never decrypted or inspected — only the
  # stanza timestamp and the group's stored timer are consulted.
  defp ephemeral_expired?(%{"tag" => "message"} = node) do
    from = attr(node, "from")

    if is_group_jid(from) do
      case Groups.get(from) do
        %{"ephemeral" => exp} when is_integer(exp) and exp > 0 ->
          now = System.system_time(:second)
          sent = parse_int(attr(node, "t"), now)
          now - sent >= exp

        _ ->
          false
      end
    else
      false
    end
  end

  defp ephemeral_expired?(_), do: false
end
