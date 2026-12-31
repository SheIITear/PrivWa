defmodule WA.Session.Routing.Group do
  @moduledoc """
  Group message fan-out: sender-key distribution (embedded SKDM or buffered),
  per-participant device targeting and group sender attribution.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Features.Groups
  alias WA.Session.Routing

  def route_group_message(state, node, group_jid) do
    group = Groups.get(group_jid)
    children = Codec.children(node)
    participants = Enum.find(children, &(&1["tag"] == "participants"))
    skmsg = Enum.filter(children, &(&1["tag"] == "enc" and attr(&1, "type") == "skmsg"))
    extras = Enum.filter(children, &(&1["tag"] in ["device-identity"]))
    direct_enc = Enum.filter(children, &(&1["tag"] == "enc" and attr(&1, "type") in ["pkmsg", "msg"]))
    target = attr(node, "participant")

    cond do
      group != nil and not Groups.member?(group, state.jid || "") ->
        Logger.info(
          "Session #{state.conn_id}: rejected message from non-member #{inspect(state.jid)} to group #{group_jid}"
        )

        {:ok, Routing.reject_message(state, node, group_jid, 403)}

      group != nil and group["announce"] == true and not Groups.admin?(group, Groups.canonical_user(state.jid)) ->
        Logger.info("Session #{state.conn_id}: rejected non-admin message to announce group #{group_jid}")
        {:ok, Routing.reject_message(state, node, group_jid, 403)}

      group != nil and participants == nil and skmsg == [] and direct_enc != [] and
          is_binary(target) and target != "" ->
        route_group_targeted_skdm(state, node, group_jid, direct_enc, extras, target)

      true ->
        do_route_group_message(state, node, group_jid, group, participants, skmsg, extras)
    end
  end

  defp route_group_targeted_skdm(state, node, group_jid, enc_children, extras, participant) do
    sender_pn = strip_device(state.jid || "")
    sender_lid = if is_binary(state.lid), do: strip_device(state.lid)
    now = Integer.to_string(System.system_time(:second))

    base_attrs = %{
      "id" => attr(node, "id") || "",
      "type" => attr(node, "type") || "text",
      "from" => group_jid,
      "t" => now
    }

    targets = expand_target(participant)

    {:ok, acc} =
      Enum.reduce(targets, {:ok, state}, fn dev_jid, {:ok, acc} ->
        attrs =
          base_attrs
          |> Map.merge(group_sender_attrs(nil, dev_jid, sender_pn, sender_lid))
          |> Map.put("to", dev_jid)

        stanza = %{"tag" => "message", "attrs" => attrs, "children" => enc_children ++ extras}
        {:ok, acc} = deliver_one(acc, stanza, dev_jid)
        {:ok, acc}
      end)

    {:ok, Routing.maybe_ack_message(acc, node, group_jid)}
  end

  defp do_route_group_message(state, node, group_jid, group, participants, skmsg, extras) do
    state =
      if group do
        sender_pn = strip_device(state.jid || "")
        sender_lid = if is_binary(state.lid), do: strip_device(state.lid)
        now = Integer.to_string(System.system_time(:second))

        base_attrs = %{
          "id" => attr(node, "id") || "",
          "type" => attr(node, "type") || "text",
          "from" => group_jid,
          "t" => now
        }

        targets = Groups.member_device_jids(group)
        lid_group? = group["addressing_mode"] == "lid"

        {:ok, acc} =
          Enum.reduce(targets, {:ok, state}, fn dev_jid, {:ok, acc} ->
            sender_attrs = group_sender_attrs(participants, dev_jid, sender_pn, sender_lid, lid_group?)
            deliver_jid = if lid_group?, do: (lid_device_jid(dev_jid) || dev_jid), else: dev_jid
            attrs = base_attrs |> Map.merge(sender_attrs) |> Map.put("to", deliver_jid)

            {skdm_children, skdm_extras, acc} = skdm_for_device(acc, participants, dev_jid)
            content_children = skmsg ++ extras

            children = skdm_children ++ skdm_extras ++ content_children

            acc =
              if children != [] do
                stanza = %{"tag" => "message", "attrs" => attrs, "children" => children}
                {:ok, acc} = deliver_one(acc, stanza, deliver_jid)
                acc
              else
                acc
              end

            {:ok, acc}
          end)

        Routing.maybe_ack_message(acc, node, group_jid)
      else
        Logger.warning("Session #{state.conn_id}: group message for unknown group #{group_jid} dropped")
        Routing.maybe_ack_message(state, node, group_jid)
      end

    {:ok, state}
  end

  # Pick the sender-key distribution `<enc>` children for one member device:
  # the per-device `<participants><to>` entry if the sender embedded one, else
  # a buffered single-device DM from this sender (converted to group context).
  defp skdm_for_device(state, participants, dev_jid) do
    embedded =
      case participants && Enum.find(Codec.children(participants), &(&1["tag"] == "to" and attr(&1, "jid") in device_jid_aliases(dev_jid))) do
        %{} = to_node -> Codec.children(to_node) |> Enum.filter(&(&1["tag"] == "enc"))
        _ -> []
      end

    if embedded != [] do
      {embedded, [], state}
    else
      case Enum.find(state.pending_dms, &(&1.device_jid == dev_jid)) do
        nil ->
          {[], [], state}

        entry ->
          state = %{state | pending_dms: List.delete(state.pending_dms, entry)}
          {entry.enc_children, entry.extras, state}
      end
    end
  end

  # All device-JID forms of a member device: its PN device JID and (if the
  # account has a LID) its LID device JID.
  defp device_jid_aliases(dev_jid) do
    [dev_jid | List.wrap(lid_device_jid(dev_jid))]
  end

  defp lid_device_jid(dev_jid) do
    case String.split(dev_jid, "@", parts: 2) do
      [user_dev, "s.whatsapp.net"] ->
        {phone, idx} =
          case String.split(user_dev, ":", parts: 2) do
            [p, i] -> {p, i}
            [p] -> {p, "0"}
          end

        case Accounts.get_account(phone) do
          nil ->
            nil

          account ->
            case Integer.parse(idx) do
              {n, _} -> Accounts.lid_jid(account.lid_user, n)
              :error -> nil
            end
        end

      _ ->
        nil
    end
  end

  defp group_sender_attrs(participants, dev_jid, sender_pn, sender_lid, lid_group? \\ false) do
    entry_jid =
      case participants &&
             Enum.find(
               Codec.children(participants),
               &(&1["tag"] == "to" and attr(&1, "jid") in device_jid_aliases(dev_jid))
             ) do
        %{} = to_node -> attr(to_node, "jid") || ""
        _ -> nil
      end

    cond do
      participants != nil and is_binary(entry_jid) and WA.Core.JID.lid?(entry_jid) ->
        %{"participant" => sender_lid || sender_pn || ""}
        |> maybe_attr("participant_pn", sender_pn)
        |> maybe_attr("addressing_mode", if(sender_lid, do: "lid", else: nil))

      participants != nil and is_binary(entry_jid) ->
        %{"participant" => sender_pn || ""}
        |> maybe_attr("participant_lid", sender_lid)

      participants != nil ->
        # No matching participant entry: keep the LID-style attribution.
        %{"participant" => sender_lid || sender_pn || ""}
        |> maybe_attr("participant_pn", sender_pn)
        |> maybe_attr("addressing_mode", if(sender_lid, do: "lid", else: nil))

      lid_group? and is_binary(sender_lid) ->
        %{"participant" => sender_lid}
        |> maybe_attr("participant_pn", sender_pn)
        |> Map.put("addressing_mode", "lid")

      true ->
        %{"participant" => sender_pn || ""}
        |> maybe_attr("participant_lid", sender_lid)
    end
  end
end
