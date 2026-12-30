defmodule WA.Session.Group.Links do
  @moduledoc """
  Community / sub-group linking, group reports and revoke requests, and
  sub-group suggestions (`w:g2` link/unlink/report/suggestion actions).
  """

  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Features.Groups
  alias WA.Session.Group.IQ, as: GroupIQ

  def group_reports_set(state, node, child, group) do
    reports_child = if child["tag"] == "reports", do: child, else: Codec.child(child, "reports")

    entries =
      case reports_child do
        nil ->
          []

        rc ->
          Codec.children(rc)
          |> Enum.filter(&(&1["tag"] == "report"))
          |> Enum.map(&Map.get(&1, "attrs", %{}))
      end

    if entries != [] do
      stored = group["reports"] || []
      {:ok, _} = Groups.update(group["jid"], &Map.put(&1, "reports", Enum.take(stored ++ entries, 100)))
    end

    {:ok, push_iq_result(state, node, [])}
  end

  # <revoke><participant jid=…/></revoke>: revoke outstanding join requests.
  def group_revoke_request(state, node, child, group, _sender) do
    revoke = if child["tag"] == "revoke", do: child, else: Codec.child(child, "revoke")

    jids =
      case revoke do
        nil ->
          []

        r ->
          Codec.children(r)
          |> Enum.filter(&(&1["tag"] == "participant"))
          |> Enum.map(&(attr(&1, "jid") || ""))
          |> Enum.reject(&(&1 == ""))
      end

    canonical = Enum.map(jids, &Groups.canonical_user/1)
    reqs = group["join_requests"] || []
    remaining = Enum.reject(reqs, fn r -> r["jid"] in canonical end)
    {:ok, _} = Groups.update(group["jid"], &Map.put(&1, "join_requests", remaining))

    participants = Enum.map(jids, fn jid -> Codec.node("participant", %{"jid" => jid}) end)
    {:ok, push_iq_result(state, node, [Codec.node("revoke", %{}, participants)])}
  end

  # <join_linked_group jid=…/>: join a linked child group of this community.
  def group_join_linked(state, node, child, group, sender) do
    target_jid =
      attr(child, "jid") ||
        (Codec.child(child, "group") && attr(Codec.child(child, "group"), "jid")) ||
        ""

    case Enum.find(Groups.linked_children(group), &(&1["jid"] == target_jid)) do
      nil ->
        {:ok, push_iq_result(state, node, [])}

      linked ->
        canonical = Groups.canonical_user(sender)

        if Groups.member?(linked, canonical) do
          {:ok, push_iq_result(state, node, [])}
        else
          entry = Groups.participant_entry(canonical)

          {:ok, updated} =
            Groups.update(linked["jid"], fn g ->
              Map.update!(g, "participants", fn ps -> ps ++ [entry] end)
            end)

          change = Codec.node("add", %{"reason" => "invite"}, [GroupIQ.participant_node(entry)])
          state = GroupIQ.notify_group(state, updated, Groups.member_jids(updated), sender, [change])
          {:ok, push_iq_result(state, node, [])}
        end
    end
  end

  # <sub_group_suggestion><subject>…</subject><description>…</description></sub_group_suggestion>
  def group_sub_group_suggestion(state, node, child, group, sender) do
    now = System.system_time(:second)
    jid = WA.Core.Ids.gen_group_id() <> "@g.us"
    creator = Groups.canonical_user(sender)

    suggestion = %{
      "jid" => jid,
      "creator" => creator,
      "creation" => now,
      "subject" => attr(child, "subject") || text_content(Codec.child(child, "subject")) || "",
      "description" => text_content(Codec.child(child, "description")) || ""
    }

    existing = group["sub_group_suggestions"] || []
    {:ok, _} = Groups.update(group["jid"], &Map.put(&1, "sub_group_suggestions", existing ++ [suggestion]))

    out =
      Codec.node(
        "sub_group_suggestion",
        %{
          "jid" => jid,
          "creator" => creator,
          "creation" => Integer.to_string(now)
        }
        |> maybe_attr("creator_pn", if(WA.Core.JID.pn?(creator), do: creator, else: nil)),
        [Codec.node("description", %{})]
      )

    {:ok, push_iq_result(state, node, [out])}
  end

  # <sub_group_suggestions_action><approve|reject|cancel><sub_group_suggestion jid=…/>…
  def group_sub_group_suggestions_action(state, node, child, group, _sender) do
    suggestions = group["sub_group_suggestions"] || []

    action_child =
      Enum.find(Codec.children(child), &(&1["tag"] in ["approve", "reject", "cancel"]))

    action = if action_child, do: action_child["tag"], else: "cancel"

    items =
      case action_child do
        nil -> []
        ac -> Codec.children(ac) |> Enum.filter(&(&1["tag"] == "sub_group_suggestion"))
      end

    jids = items |> Enum.map(&(attr(&1, "jid") || "")) |> Enum.reject(&(&1 == ""))

    remaining =
      if action == "cancel" do
        suggestions
      else
        Enum.reject(suggestions, fn s -> s["jid"] in jids end)
      end

    {:ok, _} = Groups.update(group["jid"], &Map.put(&1, "sub_group_suggestions", remaining))

    response_items =
      Enum.map(jids, fn jid ->
        s = Enum.find(suggestions, &(&1["jid"] == jid)) || %{"jid" => jid, "creator" => "", "creation" => 0}

        Codec.node("sub_group_suggestion", %{
          "jid" => jid,
          "creator" => s["creator"] || "",
          "creation" => Integer.to_string(s["creation"] || 0)
        })
      end)

    response = Codec.node("sub_group_suggestions_action", %{}, [Codec.node(action, %{}, response_items)])
    {:ok, push_iq_result(state, node, [response])}
  end

  # <iq type=set xmlns=w:g2 to=<group>><membership_requests_action>
  #   <approve|reject><participant jid=…/>…</approve|reject>
  # </membership_requests_action></iq>

  def group_link_children(state, node, child, parent, sender) do
    links =
      if child["tag"] == "link",
        do: [child],
        else: Codec.children(child) |> Enum.filter(&(&1["tag"] == "link"))

    results =
      Enum.reduce(links, {state, :ok}, fn link, {acc, _status} ->
        link_type = attr(link, "link_type") || "sub_group"
        child_jid = (Codec.child(link, "group") && attr(Codec.child(link, "group"), "jid")) || ""

        case Groups.get(child_jid) do
          nil ->
            {acc, {:error, :not_found}}

          child_group ->
            if link_type == "sub_group" do
              {link_group_to_parent(acc, parent["jid"], child_group, sender), :ok}
            else
              {acc, :ok}
            end
        end
      end)

    case results do
      {state, :ok} -> {:ok, push_iq_result(state, node, [])}
      {state, {:error, :not_found}} -> {:ok, push_iq_error(state, node, "item-not-found", 404)}
    end
  end

  # <iq type=set to=<parent>><unlink unlink_type="sub_group"><group jid=<child>/></unlink></iq>
  def group_unlink_children(state, node, child, parent, sender) do
    unlinks =
      if child["tag"] == "unlink",
        do: [child],
        else: Codec.children(child) |> Enum.filter(&(&1["tag"] == "unlink"))

    results =
      unlinks
      |> Enum.reduce({state, :ok}, fn unlink, {acc, _status} ->
        child_jid = (Codec.child(unlink, "group") && attr(Codec.child(unlink, "group"), "jid")) || ""

        case Groups.get(child_jid) do
          nil ->
            {acc, {:error, :not_found}}

          child_group ->
            {unlink_group_from_parent(acc, parent, child_group, sender), :ok}
        end
      end)

    case results do
      {state, :ok} -> {:ok, push_iq_result(state, node, [])}
      {state, {:error, :not_found}} -> {:ok, push_iq_error(state, node, "item-not-found", 404)}
    end
  end

  def link_group_to_parent(state, parent_jid, child_group, sender_jid) do
    case Groups.get(parent_jid) do
      nil ->
        state

      parent ->
        parent_has_default =
          Enum.any?(parent["linked_groups"] || [], fn j ->
            case Groups.get(j) do
              nil -> false
              g -> g["default_sub_group"] == true
            end
          end)

        default? = not parent_has_default

        {:ok, child} =
          Groups.update(child_group["jid"], fn g ->
            g
            |> Map.put("linked_parent", parent_jid)
            |> Map.put("default_sub_group", default?)
          end)

        {:ok, parent} =
          Groups.update(parent_jid, fn g ->
            links = g["linked_groups"] || []
            if child_group["jid"] in links, do: g, else: Map.put(g, "linked_groups", links ++ [child_group["jid"]])
          end)

        notify_link_change(state, parent, child, sender_jid, :link)
    end
  end

  defp unlink_group_from_parent(state, parent, child_group, sender_jid) do
    {:ok, child} =
      Groups.update(child_group["jid"], fn g ->
        g
        |> Map.put("linked_parent", nil)
        |> Map.put("default_sub_group", false)
      end)

    {:ok, parent} =
      Groups.update(parent["jid"], fn g ->
        Map.put(g, "linked_groups", Enum.reject(g["linked_groups"] || [], &(&1 == child_group["jid"])))
      end)

    # If the removed child was the default sub-group, promote the next one.
    state =
      case Enum.find(Groups.linked_children(parent), &(&1["default_sub_group"] == true)) do
        nil ->
          case Groups.linked_children(parent) do
            [first | _] ->
              {:ok, _} = Groups.update(first["jid"], &Map.put(&1, "default_sub_group", true))
              state

            [] ->
              state
          end

        _ ->
          state
      end

    notify_link_change(state, parent, child, sender_jid, :unlink)
  end

  defp notify_link_change(state, parent, child, sender_jid, action) do
    parent_members = Groups.member_jids(parent)
    child_members = Groups.member_jids(child)

    {parent_change, child_change} =
      case action do
        :link ->
          {
            Codec.node("link", %{"link_type" => "sub_group"}, [group_link_target(child)]),
            Codec.node("link", %{"link_type" => "parent_group"}, [group_link_target(parent)])
          }

        :unlink ->
          {
            Codec.node("unlink", %{"unlink_type" => "sub_group", "unlink_reason" => ""}, [group_link_target(child)]),
            Codec.node("unlink", %{"unlink_type" => "parent_group", "unlink_reason" => ""}, [group_link_target(parent)])
          }
      end

    state = GroupIQ.notify_group(state, parent, parent_members, sender_jid, [parent_change])
    GroupIQ.notify_group(state, child, child_members, sender_jid, [child_change])
  end

  def group_link_target(group) do
    attrs = %{
      "jid" => group["jid"],
      "id" => group["id"],
      "subject" => group["subject"] || "",
      "s_t" => Integer.to_string(group["subject_time"] || 0)
    }

    children =
      if group["default_sub_group"] == true, do: [Codec.node("default_sub_group")], else: []

    Codec.node("group", attrs, children)
  end
end
