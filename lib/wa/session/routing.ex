defmodule WA.Session.Routing do
  @moduledoc """
  Stanza routing: direct 1:1 (with SKDM buffering), group fan-out (embedded or
  buffered sender-key distribution), channel/status broadcast fan-out, offline
  queueing/draining (with ephemeral expiry), and ack/receipt relay.
  """

  import WA.Core.JID, only: [is_group_jid: 1]
  require Logger
  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Features.Groups
  alias WA.Session.Routing.Delivery
  alias WA.Session.Routing.Group, as: GroupRouting
  @skdm_buffer_ms 300

  # <status to="status@broadcast" id=…>…</status> (E2EE status publish) and
  # channel statuses (<status to="…@newsletter">). Recipients receive a
  # <status> stanza with from="status@broadcast" + participant=sender device.
  def handle_status_stanza(state, node) do
    to = attr(node, "to") || ""
    id = attr(node, "id") || ""
    now = Integer.to_string(System.system_time(:second))
    children = Codec.children(node)
    participants = Enum.find(children, &(&1["tag"] == "participants"))
    content = Enum.reject(children, &(&1["tag"] == "participants"))

    if String.ends_with?(to, "@newsletter") do
      newsletter = WA.Features.Newsletters.ensure(state.jid, to, nil)

      entry =
        WA.Features.Newsletters.store_message(
          newsletter["jid"],
          %{"id" => id, "type" => attr(node, "type") || "text", "t" => now},
          content
        )

      sid = entry && entry["server_id"]
      targets = WA.Features.Newsletters.subscriber_device_jids(newsletter)

      Enum.reduce(targets, {:ok, state}, fn dev, {:ok, acc} ->
        attrs =
          %{
            "id" => id,
            "from" => to,
            "to" => dev,
            "t" => now
          }
          |> then(fn a -> if sid, do: Map.put(a, "server_id", Integer.to_string(sid)), else: a end)

        deliver_one(acc, %{"tag" => "status", "attrs" => attrs, "children" => content}, dev)
      end)
    else
      targets = status_broadcast_targets(state)

      Enum.reduce(targets, {:ok, state}, fn dev, {:ok, acc} ->
        payload =
          case participants do
            nil ->
              content

            p ->
              to_node =
                Enum.find(Codec.children(p), &(&1["tag"] == "to" and attr(&1, "jid") == dev))

              enc = if to_node, do: Codec.children(to_node), else: []
              enc ++ content
          end

        if payload == [] do
          {:ok, acc}
        else
          attrs =
            %{
              "id" => id,
              "from" => "status@broadcast",
              "participant" => state.jid || "",
              "to" => dev,
              "t" => now
            }
            |> maybe_attr("participant_pn", state.jid)
            |> maybe_attr("participant_lid", state.lid)

          deliver_one(acc, %{"tag" => "status", "attrs" => attrs, "children" => payload}, dev)
        end
      end)
    end
  end

  def handle_stanza(state, node) do
    # Newsletter view receipts (<receipt type="view" to="…@newsletter">) update
    # channel view counters and are acknowledged directly.
    if node["tag"] == "receipt" and attr(node, "type") == "view" and
         String.ends_with?(attr(node, "to") || "", "@newsletter") do
      WA.Session.IQ.Newsletter.handle_view_receipt(state, node)
    else
      route_stanza(state, node)
    end
  end

  ## ── Stanza routing: queue + exact-JID delivery ────────────────────────

  def handle_ack(state, node) do
    id = attr(node, "id")
    to = attr(node, "to")
    cls = attr(node, "class")

    if cls == "message" and is_binary(id) and id != "" and is_binary(to) and to != "" do
      if is_group_jid(to) do
        group = Groups.get(to)
        targets = if group, do: Groups.member_device_jids(group), else: []

        Enum.reduce(targets, {:ok, state}, fn target, {:ok, acc} ->
          receipt =
            Codec.node("receipt", %{
              "id" => id,
              "type" => "delivery",
              "from" => to,
              "participant" => acc.jid || "",
              "to" => target,
              "t" => Integer.to_string(System.system_time(:second))
            })

          deliver_one(acc, receipt, target)
        end)
      else
        from =
          cond do
            WA.Core.JID.lid?(to) and is_binary(state.lid) -> strip_device(state.lid)
            true -> strip_device(state.jid || "")
          end

        targets = expand_target(to)

        Enum.reduce(targets, {:ok, state}, fn target, {:ok, acc} ->
          receipt =
            Codec.node("receipt", %{
              "id" => id,
              "type" => "delivery",
              "from" => from,
              "to" => target,
              "t" => Integer.to_string(System.system_time(:second))
            })

          deliver_one(acc, receipt, target)
        end)
      end
    else
      {:ok, state}
    end
  end

  defp route_stanza(state, %{"tag" => "message"} = node) do
    case attr(node, "to") do
      nil ->
        Logger.debug("Session #{state.conn_id}: message without to, dropped")
        {:ok, state}

      to ->
        cond do
          is_group_jid(to) -> GroupRouting.route_group_message(state, node, to)
          broadcast_jid?(to) -> route_broadcast_message(state, node, to)
          true -> route_direct_stanza(state, node, to)
        end
    end
  end

  defp route_stanza(state, node) do
    case attr(node, "to") do
      nil ->
        Logger.debug("Session #{state.conn_id}: #{node["tag"]} without to, dropped")
        {:ok, state}

      to ->
        route_direct_stanza(state, node, to)
    end
  end

  defp route_direct_stanza(state, node, to) do
    participants =
      if node["tag"] == "message" do
        Enum.find(Codec.children(node), &(&1["tag"] == "participants"))
      else
        nil
      end

    targets =
      cond do
        participants != nil ->
          participant_jids =
            Codec.children(participants)
            |> Enum.filter(&(&1["tag"] == "to"))
            |> Enum.map(&(attr(&1, "jid") || ""))

          if Enum.any?(Codec.children(node), &(&1["tag"] == "enc")) and
               not is_group_jid(to) and not WA.Core.JID.device?(to) do
            Enum.uniq(participant_jids ++ [to])
          else
            participant_jids
          end

        node["tag"] == "message" and Enum.any?(Codec.children(node), &(&1["tag"] == "enc")) ->
          [to]

        is_group_jid(to) ->
          case Groups.get(to) do
            nil -> []
            group -> Groups.member_device_jids(group)
          end

        true ->
          expand_target(to)
      end

    device_jids = targets |> Enum.reject(&(&1 == ""))

    if node["tag"] == "message" and is_binary(state.jid) do
      Delivery.record_addressing(state.jid, device_jids)
    end

    cond do
      single_device_message?(node, participants, device_jids) ->
        [device_jid] = device_jids
        to_node = Enum.find(Codec.children(participants), &(&1["tag"] == "to"))
        encs = Codec.children(to_node) |> Enum.filter(&(&1["tag"] == "enc"))
        extras = node |> Codec.children() |> Enum.filter(&(&1["tag"] == "device-identity"))
        ref = make_ref()
        Process.send_after(self(), {:flush_pending_dm, ref}, @skdm_buffer_ms)

        entry = %{
          ref: ref,
          node: node,
          participants: participants,
          device_jid: device_jid,
          enc_children: encs,
          extras: extras
        }

        state = %{state | pending_dms: state.pending_dms ++ [entry]}
        state = maybe_ack_message(state, node, to)
        {:ok, state}

      true ->
        state =
          case device_jids do
            [] ->
              Logger.debug("Session #{state.conn_id}: #{node["tag"]} has no device targets, dropped")
              state

            jids ->
              {:ok, acc} =
                Enum.reduce(jids, {:ok, state}, fn device_jid, {:ok, acc} ->
                  delivered = Delivery.build_delivered(acc, node, participants, device_jid)
                  deliver_one(acc, delivered, device_jid)
                end)

              acc
          end

        state = maybe_ack_message(state, node, to)
        {:ok, state}
    end
  end

  # A 1:1 <message> that carries exactly one device target with one pairwise
  # `<enc>` and no top-level ciphertext (the shape used for both regular DMs
  # and separately-sent sender-key distributions).
  defp single_device_message?(%{"tag" => "message"} = node, participants, device_jids) do
    participants != nil and length(device_jids) == 1 and
      not Enum.any?(Codec.children(node), &(&1["tag"] == "enc")) and
      (case Codec.children(participants) |> Enum.filter(&(&1["tag"] == "to")) do
         [to_node] ->
           case Codec.children(to_node) |> Enum.filter(&(&1["tag"] == "enc")) do
             [enc] -> attr(enc, "type") in ["pkmsg", "msg"]
             _ -> false
           end

         _ ->
           false
       end)
  end

  defp single_device_message?(_node, _participants, _device_jids), do: false

  # Deliver a buffered 1:1 message once the SKDM conversion window elapsed.
  def deliver_pending_dm(state, entry) do
    delivered = Delivery.build_delivered(state, entry.node, entry.participants, entry.device_jid)
    {:ok, state} = deliver_one(state, delivered, entry.device_jid)
    state
  end

  defp broadcast_jid?(jid), do: is_binary(jid) and (String.ends_with?(jid, "@newsletter") or String.ends_with?(jid, "@broadcast"))

  # Broadcast / newsletter / status messages:
  #  * channels (`@newsletter`) fan out only to devices of subscribed
  #    accounts (subscription state is managed through the MEX/newsletter IQs;
  #    an unknown channel is implicitly created with the sender as owner).
  #  * status broadcasts (`@broadcast`) have no contact graph here, so they
  #    fan out to every simulated account.
  defp route_broadcast_message(state, node, to) do
    children = Codec.children(node)
    participants = Enum.find(children, &(&1["tag"] == "participants"))
    extras = Enum.filter(children, &(&1["tag"] in ["device-identity"]))
    content_children = Enum.reject(children, &(&1["tag"] == "participants"))
    now = Integer.to_string(System.system_time(:second))
    newsletter? = String.ends_with?(to, "@newsletter")

    # Channel reactions are not fanned out as message stanzas: they update the
    # stored channel message's reaction counters and push a live update.
    if newsletter? and attr(node, "type") == "reaction" do
      state = WA.Session.IQ.Newsletter.handle_reaction_message(state, node, to)
      {:ok, state}
    else
      server_id =
        if newsletter? do
          newsletter = WA.Features.Newsletters.ensure(state.jid, to, nil)

          # Newsletter sends carry plaintext content directly; keep any
          # non-enc children (e.g. <plaintext>, <reaction>, …).
          entry = WA.Features.Newsletters.store_message(newsletter["jid"], node["attrs"] || %{}, content_children)
          entry && entry["server_id"]
        else
          nil
        end

      targets =
        if newsletter? do
          newsletter = WA.Features.Newsletters.ensure(state.jid, to, nil)
          WA.Features.Newsletters.subscriber_device_jids(newsletter)
        else
          status_broadcast_targets(state)
        end

      {:ok, acc} =
        Enum.reduce(targets, {:ok, state}, fn dev_jid, {:ok, acc} ->
          payload =
            case participants do
              nil ->
                content_children

              p ->
                to_node =
                  Enum.find(Codec.children(p), fn c ->
                    c["tag"] == "to" and
                      (attr(c, "jid") == dev_jid or
                         strip_device(attr(c, "jid") || "") == strip_device(dev_jid))
                  end)

                case to_node do
                  nil ->
                    []

                  %{} = tn ->
                    enc_children = Codec.children(tn)
                    if enc_children == [], do: content_children, else: enc_children ++ extras
                end
            end

          if payload == [] do
            {:ok, acc}
          else
            attrs =
              %{
                "id" => attr(node, "id") || "",
                "type" => attr(node, "type") || "text",
                "from" => to,
                "to" => dev_jid,
                "t" => now
              }
              |> then(fn a -> if server_id, do: Map.put(a, "server_id", Integer.to_string(server_id)), else: a end)

            stanza = %{"tag" => "message", "attrs" => attrs, "children" => payload}
            deliver_one(acc, stanza, dev_jid)
          end
        end)

      # Broadcast/status messages have no per-recipient delivery ack from
      # another device (the only participant is the sender's own device), so
      # the sender never gets the delivery-level receipt it needs to clear the
      # pending outbox state. Send a server receipt addressed back to the
      # sender with from=<broadcast jid>, mirroring the DM offline-queue path.
      state = maybe_ack_message(acc, node, to)
      state = maybe_broadcast_receipt(state, node, to)
      {:ok, state}
    end
  end

  defp maybe_broadcast_receipt(state, %{"tag" => "message"} = node, to) do
    case attr(node, "id") do
      id when is_binary(id) and id != "" and is_binary(state.jid) ->
        # Status/broadcast messages have no recipient device to send a delivery
        # receipt, so the server generates one addressed back to the sender.
        # Shape mirrors a group delivery receipt: from=<broadcast jid>,
        # participant=<distribution member (first <participants><to>)>.
        participant_jid =
          case Enum.find(Codec.children(node), &(&1["tag"] == "participants")) do
            nil ->
              nil

            p ->
              Enum.find_value(Codec.children(p), fn c ->
                if c["tag"] == "to", do: attr(c, "jid"), else: nil
              end)
          end

        attrs =
          %{
            "class" => "message",
            "id" => id,
            "from" => to,
            "to" => state.jid,
            "type" => "delivery",
            "t" => Integer.to_string(System.system_time(:second))
          }
          |> then(fn a ->
            if is_binary(participant_jid), do: Map.put(a, "participant", participant_jid), else: a
          end)

        push_out(state, Codec.node("receipt", attrs))

      _ ->
        state
    end
  end

  defp maybe_broadcast_receipt(state, _node, _to), do: state

  # Status broadcasts honour the sender's status privacy setting (default
  # "contacts" = every simulated account; allowlist/blacklist restrict it).
  defp status_broadcast_targets(state) do
    phone = state.phone || phone_part(state.jid || "")
    lists = WA.Session.Privacy.status_privacy(phone)
    primary = List.first(lists) || %{"type" => "contacts", "list" => []}
    type = primary["type"] || "contacts"
    allowed = MapSet.new(Enum.map(primary["list"] || [], &Groups.canonical_user/1))

    own_jids = [state.jid, state.lid] |> Enum.reject(&is_nil/1)

    accounts =
      Accounts.list_accounts()
      |> Enum.filter(fn a ->
        user = Accounts.phone_jid(a.phone)

        case type do
          t when t in ["whitelist", "contact_allowlist"] -> MapSet.member?(allowed, user)
          t when t in ["blacklist", "contact_blacklist"] -> not MapSet.member?(allowed, user)
          "none" -> false
          _ -> true
        end
      end)

    account_devices = Enum.flat_map(accounts, fn a -> Enum.map(a.devices || [], & &1["jid"]) end)

    if type == "none" do
      own_jids
    else
      (own_jids ++ account_devices) |> Enum.uniq()
    end
  end

  def maybe_ack_message(state, %{"tag" => "message"} = node, to) do
    case attr(node, "id") do
      id when is_binary(id) and id != "" ->
        # Derive a stable server_id for the message id in the 99..2147476647
        # range so retries of the same message keep the same id.
        server_id = 100 + rem(:erlang.phash2(id), 2_147_476_500)

        attrs =
          %{
            "id" => id,
            "class" => "message",
            "from" => attr(node, "to"),
            "to" => state.jid || to,
            "t" => Integer.to_string(System.system_time(:second)),
            "server_id" => Integer.to_string(server_id)
          }
          |> maybe_attr("phash", attr(node, "phash"))
          |> maybe_attr("addressing_mode", attr(node, "addressing_mode"))

        push_out(state, Codec.node("ack", attrs))

      _ ->
        state
    end
  end

  def maybe_ack_message(state, _node, _to), do: state

  def reject_message(state, %{"tag" => "message"} = node, to, code) do
    case attr(node, "id") do
      id when is_binary(id) and id != "" ->
        ack =
          Codec.node("ack", %{
            "id" => id,
            "class" => "message",
            "to" => to,
            "t" => Integer.to_string(System.system_time(:second)),
            "error" => Integer.to_string(code)
          })

        push_out(state, ack)

      _ ->
        state
    end
  end

  def reject_message(state, _node, _to, _code), do: state

  # A stanza addressed to a user JID (no device part) fans out to every device
  # of that account in the same domain (e.g. chatstate/receipt sent to


end
