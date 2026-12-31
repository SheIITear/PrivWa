defmodule WA.Session.Group.IQ do
  @moduledoc """
  Group IQ (`xmlns="w:g2"`) handling: create/query/join/leave, roles and
  authorization, settings (subject/topic/locked/announce/ephemeral/approval),
  participant updates, communities (link/unlink/sub_groups) and `w:gp2`
  group-change notifications.
  """

  import WA.Core.JID, only: [is_group_jid: 1]
  require Logger
  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Features.Groups
  alias WA.Session.Group.Links, as: GroupLinks
  alias WA.Session.Group.Members, as: GroupMembers
  @server_jid "s.whatsapp.net"

  ## ── Group IQ (xmlns="w:g2") ─────────────────────────────────────────


  def handle_group_iq(state, node, child) do
    to = attr(node, "to") || ""
    type = attr(node, "type") || "get"
    tag = child["tag"]

    cond do
      group_server_target?(to) and type == "set" and tag == "create" ->
        group_create(state, node, child)

      group_server_target?(to) and type == "get" and tag == "participating" ->
        group_participating(state, node)

      group_server_target?(to) and tag == "invite" and type == "get" ->
        group_invite_preview(state, node, child)

      group_server_target?(to) and tag == "invite" ->
        group_join_by_code(state, node, child)

      group_server_target?(to) and tag == "accept" ->
        group_join_by_code(state, node, child)

      group_server_target?(to) and type == "set" and tag == "leave" ->
        group_leave_server(state, node, child)

      is_group_jid(to) ->
        group_target_iq(state, node, child, to, type, tag)

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  # <iq type=set xmlns=w:g2 to=@g.us><create subject=… key=…>
  #   <participant jid=…/>…<description><body>…</body></description>
  #   <locked/><announcement/><ephemeral expiration=…/>
  #   <member_add_mode>…</member_add_mode>
  #   <membership_approval_mode><group_join state=…/></membership_approval_mode>
  # </create></iq>
  defp group_create(state, node, child) do
    subject = attr(child, "subject") || ""
    key = attr(child, "key") || ""

    description =
      case Codec.child(child, "description") do
        nil -> ""
        d -> text_content(Codec.child(d, "body")) || ""
      end

    participant_jids =
      Codec.children(child)
      |> Enum.filter(&(&1["tag"] == "participant"))
      |> Enum.map(&(attr(&1, "jid") || ""))
      |> Enum.reject(&(&1 == ""))

    parent_node = Codec.child(child, "parent")
    linked_node = Codec.child(child, "linked_parent")

    opts = %{
      description: description,
      locked: Codec.child(child, "locked") != nil,
      announce: Codec.child(child, "announcement") != nil,
      ephemeral: parse_int(attr(Codec.child(child, "ephemeral") || %{"attrs" => %{}}, "expiration"), 0),
      member_add_mode: text_content(Codec.child(child, "member_add_mode")) || "all_member_add",
      join_approval: join_approval?(child),
      addressing_mode: create_addressing_mode(state, child),
      is_parent: parent_node != nil,
      default_membership_approval_mode:
        (parent_node && attr(parent_node, "default_membership_approval_mode")) || "request_required",
      linked_parent: linked_node && attr(linked_node, "jid")
    }

    {:ok, group} = Groups.create(state.jid, subject, participant_jids, opts)

    create_child = Codec.node("create", %{"key" => key, "type" => "new"}, [group_node(group)])
    state = notify_group(state, group, Groups.member_jids(group), state.jid, [create_child])

    # A sub-group created inside a community is linked to its parent and the
    # parent's members are notified of the new <link link_type="sub_group">.
    state =
      case group["linked_parent"] do
        nil -> state
        parent_jid -> GroupLinks.link_group_to_parent(state, parent_jid, group, state.jid)
      end

    Logger.info(
      "Session #{state.conn_id}: group #{group["jid"]} created (#{length(group["participants"])} members)"
    )

    {:ok, push_iq_result(state, node, [group_node(group)])}
  end

  # <iq type=get xmlns=w:g2 to=@g.us><participating><participants/><description/></participating></iq>
  defp group_participating(state, node) do
    groups = Groups.list_for(state.jid)
    children = Enum.map(groups, &group_node/1)
    {:ok, push_iq_result(state, node, [Codec.node("groups", %{}, children)])}
  end

  defp group_invite_preview(state, node, child) do
    code = attr(child, "code") || ""

    case Groups.find_by_invite(code) do
      nil -> {:ok, push_iq_error(state, node, "not-acceptable", 406)}
      group -> {:ok, push_iq_result(state, node, [group_node(group)])}
    end
  end

  # <iq type=set xmlns=w:g2 to=@g.us><invite code=…/></iq> → join by invite
  # code. With join approval enabled the request is parked in the group's
  # join_requests list and answered with <membership_approval_request jid=…>.
  defp group_join_by_code(state, node, child) do
    code = attr(child, "code") || ""

    case Groups.find_by_invite(code) do
      nil ->
        {:ok, push_iq_error(state, node, "not-acceptable", 406)}

      group ->
        canonical = Groups.canonical_user(state.jid)
        entry = Groups.participant_entry(canonical)

        cond do
          Groups.member?(group, canonical) ->
            {:ok, push_iq_result(state, node, [group_node(group)])}

          group["join_approval"] ->
            reqs = group["join_requests"] || []

            reqs =
              if Enum.any?(reqs, &(&1["jid"] == entry["jid"])) do
                reqs
              else
                reqs ++ [%{"jid" => entry["jid"], "lid" => entry["lid"], "t" => System.system_time(:second)}]
              end

            {:ok, _group} = Groups.update(group["jid"], &Map.put(&1, "join_requests", reqs))

            {:ok,
             push_iq_result(state, node, [
               Codec.node("membership_approval_request", %{"jid" => entry["jid"]})
             ])}

          true ->
            {:ok, updated} =
              Groups.update(group["jid"], fn g ->
                Map.update!(g, "participants", fn ps -> ps ++ [entry] end)
              end)

            add_child = Codec.node("add", %{"reason" => "invite"}, [participant_node(entry)])
            state = notify_group(state, updated, Groups.member_jids(updated), state.jid, [add_child])
            {:ok, push_iq_result(state, node, [group_node(updated)])}
        end
    end
  end

  defp group_target_iq(state, node, child, to, type, tag) do
    case Groups.get(to) do
      nil ->
        {:ok, push_iq_error(state, node, "item-not-found", 404)}

      group ->
        {admin?, _superadmin?, member?} = group_roles(group, state)

        cond do
          type == "get" and tag == "query" and not member? and Codec.child(child, "add_request") == nil ->
            {:ok, push_iq_error(state, node, "forbidden", 403)}

          type == "get" and tag in ["query", "add_request"] ->
            {:ok, push_iq_result(state, node, [group_node(group)])}

          type == "get" and tag == "membership_approval_requests" ->
            if admin? do
              reqs = group["join_requests"] || []

              children =
                Enum.map(reqs, fn r ->
                  Codec.node("membership_approval_request", %{
                    "jid" => r["jid"],
                    "request_time" => Integer.to_string(r["t"] || 0)
                  })
                end)

              {:ok,
               push_iq_result(state, node, [
                 Codec.node("membership_approval_requests", %{"requestor_fetch" => "true"}, children)
               ])}
            else
              {:ok, push_iq_error(state, node, "forbidden", 403)}
            end

          type == "get" and tag == "invite" ->
            {:ok, push_iq_result(state, node, [Codec.node("invite", %{"code" => group["invite_code"]})])}

          type == "get" and tag == "sub_groups" ->
            children = Enum.map(Groups.linked_children(group), &GroupLinks.group_link_target/1)
            {:ok, push_iq_result(state, node, [Codec.node("sub_groups", %{}, children)])}

          type == "get" and tag == "query_linked" ->
            children = Enum.map(Groups.linked_children(group), &GroupLinks.group_link_target/1)
            {:ok, push_iq_result(state, node, [Codec.node("linked_groups", %{}, children)])}

          type == "get" and tag == "linked_groups_participants" ->
            participants = Groups.linked_participants(group) |> Enum.map(&participant_node/1)
            {:ok, push_iq_result(state, node, [Codec.node("linked_groups_participants", %{}, participants)])}

          type == "get" and tag in ["pictures", "picture"] ->
            group_picture_query(state, node, group, tag)

          type == "get" and tag == "reports" ->
            reports =
              (group["reports"] || [])
              |> Enum.map(fn r ->
                Codec.node("report", %{"message_id" => r["message_id"] || ""})
              end)

            {:ok, push_iq_result(state, node, [Codec.node("reports", %{}, reports)])}

          type == "set" ->
            group_set(state, node, child, group, tag)

          true ->
            {:ok, push_iq_result(state, node, [])}
        end
    end
  end

  def group_roles(group, state) do
    actor = Groups.participant(group, Groups.canonical_user(state.jid))

    {
      actor != nil and actor["role"] in ["admin", "superadmin"],
      actor != nil and actor["role"] == "superadmin",
      actor != nil
    }
  end

  defp group_set(state, node, child, group, tag) do
    now = System.system_time(:second)
    sender = state.jid
    canonical_sender = Groups.canonical_user(sender)
    {admin?, superadmin?, member?} = group_roles(group, state)

    # Authorization rules:
    #   * subject/description: any member while unlocked, admins when locked
    #   * add/remove/promote/demote + settings (locked, announce, ephemeral,
    #     modes, invite reset, join-request actions): admins only
    #   * leave / accept / cancel_membership_requests: any member (or joiner)
    allowed? =
      case tag do
        t when t in ["subject", "description"] ->
          admin? or (member? and not group["locked"])

        t
        when t in [
               "add",
               "remove",
               "promote",
               "demote",
               "locked",
               "unlocked",
               "announcement",
               "not_announcement",
               "ephemeral",
               "not_ephemeral",
               "member_add_mode",
               "membership_approval_mode",
               "invite",
               "membership_requests_action",
               "links",
               "unlink",
               "admin",
               "revoke",
               "reports",
               "frequently_forwarded_ok",
               "no_frequently_forwarded",
               "group_history",
               "no_group_history",
               "allow_admin_reports",
               "not_allow_admin_reports",
               "allow_non_admin_sub_group_creation",
               "not_allow_non_admin_sub_group_creation",
               "join_linked_group",
               "delete_parent",
               "sub_group_suggestion",
               "sub_group_suggestions_action"
             ] ->
          admin?

        _ ->
          true
      end

    if not allowed? do
      {:ok, push_iq_error(state, node, "forbidden", 403)}
    else
      do_group_set(state, node, child, group, tag, now, sender, canonical_sender, admin?, superadmin?)
    end
  end

  defp do_group_set(state, node, child, group, tag, now, sender, canonical_sender, admin?, superadmin?) do
    _ = {admin?, superadmin?}

    case tag do
      "subject" ->
        subject = text_content(child) || ""

        {:ok, group} =
          Groups.update(group["jid"], fn g ->
            g
            |> Map.put("subject", subject)
            |> Map.put("subject_time", now)
            |> Map.put("subject_owner", canonical_sender)
          end)

        change =
          Codec.node("subject", %{
            "subject" => subject,
            "s_t" => Integer.to_string(now),
            "s_o" => sender,
            "s_o_pn" => sender
          })

        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      "description" ->
        id = attr(child, "id") || "desc-" <> random_suffix()
        deleted = attr(child, "delete") == "true"
        body = if deleted, do: "", else: text_content(Codec.child(child, "body")) || ""

        {:ok, group} =
          Groups.update(group["jid"], fn g ->
            g
            |> Map.put("description", body)
            |> Map.put("description_id", id)
            |> Map.put("description_time", now)
            |> Map.put("description_owner", canonical_sender)
          end)

        change =
          if deleted do
            Codec.node("description", %{"id" => id}, [Codec.node("delete")])
          else
            Codec.node("description", %{"id" => id}, [Codec.text_node("body", %{}, body)])
          end

        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      t when t in ["locked", "unlocked"] ->
        locked = t == "locked"
        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "locked", locked))
        change = Codec.node(t)
        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      t when t in ["announcement", "not_announcement"] ->
        announce = t == "announcement"
        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "announce", announce))
        change = Codec.node(t, %{"v_id" => random_suffix()})
        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      "ephemeral" ->
        exp = parse_int(attr(child, "expiration"), 0)
        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "ephemeral", exp))
        change = Codec.node("ephemeral", %{"expiration" => Integer.to_string(exp)})
        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [])}

      "not_ephemeral" ->
        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "ephemeral", 0))
        state = notify_group(state, group, Groups.member_jids(group), sender, [Codec.node("not_ephemeral")])
        {:ok, push_iq_result(state, node, [])}

      "membership_approval_mode" ->
        on =
          case Codec.child(child, "group_join") do
            nil -> attr(child, "state") == "on"
            gj -> attr(gj, "state") == "on"
          end

        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "join_approval", on))

        change =
          Codec.node("membership_approval_mode", %{}, [
            Codec.node("group_join", %{"state" => if(on, do: "on", else: "off")})
          ])

        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [])}

      "member_add_mode" ->
        mode = text_content(child) || "all_member_add"
        {:ok, _group} = Groups.update(group["jid"], &Map.put(&1, "member_add_mode", mode))
        {:ok, push_iq_result(state, node, [])}

      "invite" ->
        code = new_invite_code()
        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, "invite_code", code))
        change = Codec.node("invite", %{"code" => code})
        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      "leave" ->
        group_leave(state, node, group)

      "accept" ->
        canonical = Groups.canonical_user(sender)

        if Groups.member?(group, canonical) do
          {:ok, push_iq_result(state, node, [])}
        else
          entry = Groups.participant_entry(canonical)
          {:ok, updated} = Groups.update(group["jid"], fn g ->
            Map.update!(g, "participants", fn ps -> ps ++ [entry] end)
          end)

          change = Codec.node("add", %{"reason" => "invite"}, [participant_node(entry)])
          state = notify_group(state, updated, Groups.member_jids(updated), sender, [change])
          {:ok, push_iq_result(state, node, [])}
        end

      "links" ->
        GroupLinks.group_link_children(state, node, child, group, sender)

      "unlink" ->
        GroupLinks.group_unlink_children(state, node, child, group, sender)

      "membership_requests_action" ->
        GroupMembers.group_membership_action(state, node, child, group)

      "cancel_membership_requests" ->
        reqs = group["join_requests"] || []
        remaining = Enum.reject(reqs, fn r -> r["jid"] == canonical_sender end)
        {:ok, _updated} = Groups.update(group["jid"], &Map.put(&1, "join_requests", remaining))
        {:ok, push_iq_result(state, node, [])}

      t
      when t in [
             "frequently_forwarded_ok",
             "no_frequently_forwarded",
             "group_history",
             "no_group_history",
             "allow_admin_reports",
             "not_allow_admin_reports",
             "allow_non_admin_sub_group_creation",
             "not_allow_non_admin_sub_group_creation"
           ] ->
        {field, value} =
          case t do
            "frequently_forwarded_ok" -> {"frequently_forwarded", true}
            "no_frequently_forwarded" -> {"frequently_forwarded", false}
            "group_history" -> {"group_history", true}
            "no_group_history" -> {"group_history", false}
            "allow_admin_reports" -> {"allow_admin_reports", true}
            "not_allow_admin_reports" -> {"allow_admin_reports", false}
            "allow_non_admin_sub_group_creation" -> {"allow_non_admin_sub_group_creation", true}
            "not_allow_non_admin_sub_group_creation" -> {"allow_non_admin_sub_group_creation", false}
          end

        {:ok, group} = Groups.update(group["jid"], &Map.put(&1, field, value))
        change = Codec.node(t)
        state = notify_group(state, group, Groups.member_jids(group), sender, [change])
        {:ok, push_iq_result(state, node, [change])}

      "ack" ->
        {:ok, push_iq_result(state, node, [])}

      "reports" ->
        GroupLinks.group_reports_set(state, node, child, group)

      "revoke" ->
        GroupLinks.group_revoke_request(state, node, child, group, sender)

      "join_linked_group" ->
        GroupLinks.group_join_linked(state, node, child, group, sender)

      "delete_parent" ->
        {:ok, updated} =
          Groups.update(group["jid"], fn g -> Map.put(g, "linked_parent", nil) end)

        {:ok, _} = {:ok, updated}
        {:ok, push_iq_result(state, node, [])}

      "sub_group_suggestion" ->
        GroupLinks.group_sub_group_suggestion(state, node, child, group, sender)

      "sub_group_suggestions_action" ->
        GroupLinks.group_sub_group_suggestions_action(state, node, child, group, sender)

      "admin" ->
        # <admin><promote><participant jid=…/></promote><demote>…</demote></admin>
        jids_from = fn tag ->
          case Codec.child(child, tag) do
            nil ->
              []

            c ->
              Codec.children(c)
              |> Enum.filter(&(&1["tag"] == "participant"))
              |> Enum.map(&Groups.canonical_user(attr(&1, "jid") || ""))
              |> Enum.reject(&(&1 == ""))
          end
        end

        promote_jids = jids_from.("promote")
        demote_jids = jids_from.("demote")

        {:ok, updated} =
          Groups.update(group["jid"], fn g ->
            ps = g["participants"] || []

            new_ps =
              Enum.map(ps, fn p ->
                cond do
                  p["jid"] in promote_jids -> Map.put(p, "role", "admin")
                  p["jid"] in demote_jids -> Map.put(p, "role", nil)
                  true -> p
                end
              end)

            Map.put(g, "participants", new_ps)
          end)

        response_participants =
          Enum.map(promote_jids ++ demote_jids, fn jid ->
            entry = Groups.participant_entry(jid)
            Map.put(entry, "role", if(jid in promote_jids, do: "admin", else: nil))
          end)

        response_children = Enum.map(response_participants, &participant_node/1)
        recipients = Enum.uniq(Groups.member_jids(group) ++ Groups.member_jids(updated))
        state = notify_group(state, updated, recipients, sender, [Codec.node("admin", %{}, response_children)])
        {:ok, push_iq_result(state, node, [Codec.node("admin", %{}, response_children)])}

      action when action in ["add", "remove", "promote", "demote"] ->
        GroupMembers.group_participants_update(state, node, child, group, action)

      _ ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  ## ── Group reports / revoke / linked-group join / sub-group suggestions ──

  # <reports><report message_id=…/></reports> (set): record the reports on the
  # group; the get side serves them back.
  defp group_picture_query(state, node, group, tag) do
    case WA.Session.IQ.Social.group_picture_attrs(group, state) do
      nil ->
        {:ok, push_iq_error(state, node, "item-not-found", 404)}

      attrs ->
        node_out =
          if tag == "picture",
            do: Codec.node("picture", attrs),
            else: Codec.node("pictures", %{}, [Codec.node("picture", attrs)])

        {:ok, push_iq_result(state, node, [node_out])}
    end
  end

  # Deliver a w:gp2 group change notification to every device of the given
  # member user JIDs.
  def notify_group(state, group, recipient_jids, sender_jid, change_children) do
    lid_group? = group["addressing_mode"] == "lid"
    targets = recipient_jids |> Enum.flat_map(&Groups.device_jids_for_user/1) |> Enum.uniq()
    sender_lid = if WA.Core.JID.pn?(sender_jid || ""), do: lid_for(sender_jid), else: sender_jid

    change_children =
      if lid_group? do
        Enum.map(change_children, &lidify_participants(&1, "lid"))
      else
        change_children
      end

    base_attrs =
      %{
        "id" => "gp-" <> random_suffix(),
        "type" => "w:gp2",
        "from" => group["jid"],
        "participant" => (lid_group? && sender_lid) || sender_jid || "",
        "t" => Integer.to_string(System.system_time(:second))
      }
      |> maybe_attr("participant_lid", sender_lid)

    now = Integer.to_string(System.system_time(:second))

    Enum.reduce(targets, state, fn target, acc ->
      to_jid = if lid_group?, do: (lid_for(target) || strip_device(target)), else: strip_device(target)
      attrs = Map.put(base_attrs, "to", to_jid)
      notification = %{"tag" => "notification", "attrs" => attrs, "children" => change_children}
      {:ok, acc} = deliver_one(acc, notification, target)

      dirty_types =
        if group["linked_parent"] || (group["linked_groups"] || []) != [] do
          ["groups", "communities"]
        else
          ["groups"]
        end

      dirty_children = Enum.map(dirty_types, fn t -> Codec.node("dirty", %{"type" => t, "timestamp" => now}) end)

      ib = %{
        "tag" => "ib",
        "attrs" => %{
          "id" => "ib-" <> random_suffix(),
          "from" => @server_jid,
          "to" => strip_device(target)
        },
        "children" => dirty_children
      }

      if Registry.lookup(WA.SessionRegistry, {:jid, target}) != [] do
        {:ok, acc} = deliver_one(acc, ib, target)
        acc
      else
        acc
      end
    end)
  end

  def participant_node(p), do: participant_node(p, "pn")

  def participant_node(p, "lid") do
    lid_jid = p["lid"] || p["jid"]

    %{"jid" => lid_jid}
    |> maybe_attr("lid", p["lid"])
    |> maybe_attr("phone_number", if(lid_jid != p["jid"], do: p["jid"], else: nil))
    |> maybe_attr("type", p["role"])
    |> then(&Codec.node("participant", &1))
  end

  def participant_node(p, _) do
    %{"jid" => p["jid"]}
    |> maybe_attr("lid", p["lid"])
    |> maybe_attr("type", p["role"])
    |> then(&Codec.node("participant", &1))
  end

  defp lidify_participants(node, "lid") when is_map(node) do
    updated_children =
      Enum.map(node["children"] || [], fn
        %{"tag" => "participant"} = pc -> lidify_participant_node(pc)
        other -> lidify_participants(other, "lid")
      end)

    Map.put(node, "children", updated_children)
  end

  defp lidify_participants(node, _), do: node

  defp lidify_participant_node(pc) do
    pn_jid = attr(pc, "jid") || ""
    lid_jid = if WA.Core.JID.lid?(pn_jid), do: pn_jid, else: lid_for(pn_jid)
    lid_jid = lid_jid || pn_jid

    attrs =
      (pc["attrs"] || %{})
      |> Map.put("jid", lid_jid)
      |> then(fn a -> if lid_jid != pn_jid and pn_jid != "", do: Map.put(a, "phone_number", pn_jid), else: a end)

    Map.put(pc, "attrs", attrs)
  end

  # Default new groups to LID addressing per current WA protocol (WA Web creates
  # LID-addressed groups by default). Spec-defined overrides on <create>:
  # <addressing_mode_override mode="lid|pn"/> and <created_as_lid/>.
  defp create_addressing_mode(_state, child) do
    override = Codec.child(child, "addressing_mode_override")

    cond do
      attr(child, "addressing_mode") in ["lid", "pn"] ->
        attr(child, "addressing_mode")

      override && attr(override, "mode") in ["lid", "pn"] ->
        attr(override, "mode")

      Codec.child(child, "created_as_lid") != nil ->
        "lid"

      true ->
        "lid"
    end
  end

  defp group_node(group) do
    mode = group["addressing_mode"] || "pn"
    lid_mode? = mode == "lid"
    creator = if lid_mode?, do: (lid_for(group["creator"]) || group["creator"]), else: group["creator"]
    subj_owner = if lid_mode?, do: (lid_for(group["subject_owner"] || group["creator"]) || group["creator"]), else: (group["subject_owner"] || group["creator"])

    attrs = %{
      "id" => group["id"],
      "jid" => group["jid"],
      "creator" => creator,
      "subject" => group["subject"] || "",
      "s_t" => Integer.to_string(group["subject_time"] || 0),
      "s_o" => subj_owner,
      "creation" => Integer.to_string(group["creation"] || 0),
      "size" => Integer.to_string(length(group["participants"] || [])),
      "addressing_mode" => mode
    }

    participant_nodes = Enum.map(group["participants"] || [], &participant_node(&1, mode))

    description_nodes =
      if (group["description"] || "") != "" do
        [
          Codec.node(
            "description",
            %{
              "id" => group["description_id"] || "desc",
              "t" => Integer.to_string(group["description_time"] || 0),
              "participant" => group["description_owner"] || group["creator"]
            },
            [Codec.text_node("body", %{}, group["description"])]
          )
        ]
      else
        []
      end

    flag_nodes =
      [
        if(group["announce"], do: Codec.node("announcement")),
        if(group["locked"], do: Codec.node("locked")),
        Codec.node("ephemeral", %{"expiration" => Integer.to_string(group["ephemeral"] || 0)}),
        Codec.text_node("member_add_mode", %{}, group["member_add_mode"] || "all_member_add"),
        # WA Web's parser only accepts group_join state="on" here and treats the
        # node as invalid on "off" — omit it when join approval is disabled.
        if(group["join_approval"],
          do: Codec.node("membership_approval_mode", %{}, [Codec.node("group_join", %{"state" => "on"})]),
          else: nil
        ),
        if(group["is_parent"],
          do:
            Codec.node("parent", %{
              "default_membership_approval_mode" => group["default_membership_approval_mode"] || "request_required"
            })
        ),
        if(group["linked_parent"], do: Codec.node("linked_parent", %{"jid" => group["linked_parent"]})),
        if(group["default_sub_group"] == true, do: Codec.node("default_sub_group"))
      ]
      |> Enum.reject(&is_nil/1)

    Codec.node("group", attrs, participant_nodes ++ description_nodes ++ flag_nodes)
  end

  defp join_approval?(child) do
    case Codec.child(child, "membership_approval_mode") do
      nil ->
        false

      mode ->
        case Codec.child(mode, "group_join") do
          nil -> false
          gj -> attr(gj, "state") == "on"
        end
    end
  end

  defp lid_for(jid) do
    Groups.participant_entry(jid)["lid"]
  end

  defp new_invite_code do
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _ <- 1..22, into: "", do: String.at(alphabet, :rand.uniform(String.length(alphabet)) - 1)
  end

  defp group_leave_server(state, node, child) do
    group_jid =
      case Codec.child(child, "group") do
        nil -> attr(child, "id") || attr(child, "jid") || ""
        g -> attr(g, "id") || attr(g, "jid") || ""
      end

    case Groups.get(group_jid) do
      nil -> {:ok, push_iq_error(state, node, "item-not-found", 404)}
      group -> group_leave(state, node, group)
    end
  end

  defp group_leave(state, node, group) do
    sender = state.jid
    canonical_sender = Groups.canonical_user(sender)
    entry = Groups.participant_entry(canonical_sender)

    {:ok, updated} =
      Groups.update(group["jid"], fn g ->
        Map.update!(g, "participants", fn ps -> Enum.reject(ps, &(&1["jid"] == canonical_sender)) end)
      end)

    recipients = Enum.uniq(Groups.member_jids(group) ++ Groups.member_jids(updated))
    change = Codec.node("remove", %{"reason" => "leave"}, [participant_node(entry)])
    state = notify_group(state, updated, recipients, sender, [change])
    {:ok, push_iq_result(state, node, [])}
  end
end
