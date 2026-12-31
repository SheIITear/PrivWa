defmodule WA.Session.Group.Members do
  @moduledoc """
  Group membership actions: join-approval handling and add/remove/promote/demote
  participant updates with `w:gp2` notifications.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Features.Groups
  alias WA.Session.Group.IQ, as: GroupIQ

  def group_membership_action(state, node, child, group) do
    action_child = Enum.find(Codec.children(child), &(&1["tag"] in ["approve", "reject"]))
    action = if action_child, do: action_child["tag"], else: "reject"

    requested =
      case action_child do
        nil ->
          []

        c ->
          Codec.children(c)
          |> Enum.filter(&(&1["tag"] == "participant"))
          |> Enum.map(&(attr(&1, "jid") || ""))
          |> Enum.reject(&(&1 == ""))
          |> Enum.map(&Groups.canonical_user/1)
          |> Enum.uniq()
      end

    reqs = group["join_requests"] || []
    pending = Enum.filter(requested, fn j -> Enum.any?(reqs, &(&1["jid"] == j)) end)

    if action == "approve" and pending != [] do
      entries = Enum.map(pending, &Groups.participant_entry/1)

      {:ok, updated} =
        Groups.update(group["jid"], fn g ->
          ps = g["participants"] || []
          existing = MapSet.new(ps, & &1["jid"])
          new_ps = ps ++ Enum.reject(entries, &MapSet.member?(existing, &1["jid"]))

          g
          |> Map.put("participants", new_ps)
          |> Map.put("join_requests", Enum.reject(reqs, &(&1["jid"] in pending)))
        end)

      change = Codec.node("add", %{"reason" => "invite"}, Enum.map(entries, &GroupIQ.participant_node/1))
      state = GroupIQ.notify_group(state, updated, Groups.member_jids(updated), state.jid, [change])
      response = Codec.node("membership_requests_action", %{}, [Codec.node("approve", %{}, Enum.map(entries, &GroupIQ.participant_node/1))])
      {:ok, push_iq_result(state, node, [response])}
    else
      remaining = Enum.reject(reqs, &(&1["jid"] in requested))
      {:ok, _updated} = Groups.update(group["jid"], &Map.put(&1, "join_requests", remaining))
      entries = Enum.map(requested, &Groups.participant_entry/1)
      response = Codec.node("membership_requests_action", %{}, [Codec.node("reject", %{}, Enum.map(entries, &GroupIQ.participant_node/1))])
      {:ok, push_iq_result(state, node, [response])}
    end
  end

  # <iq type=set xmlns=w:g2 to=@g.us><leave><group id=<groupJid>/></leave></iq>
  def group_participants_update(state, node, child, group, action) do
    requested =
      Codec.children(child)
      |> Enum.filter(&(&1["tag"] == "participant"))
      |> Enum.map(&(attr(&1, "jid") || ""))
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(&Groups.canonical_user/1)
      |> Enum.uniq()

    {_admin?, superadmin?, _member?} = GroupIQ.group_roles(group, state)

    protected =
      Enum.filter(requested, fn j ->
        case Groups.participant(group, j) do
          %{"role" => "superadmin"} -> true
          _ -> false
        end
      end)

    if action in ["remove", "demote"] and protected != [] and not superadmin? do
      {:ok, push_iq_error(state, node, "forbidden", 403)}
    else
      do_group_participants_update(state, node, child, group, action, requested)
    end
  end

  defp do_group_participants_update(state, node, child, group, action, requested) do
    _ = child

    {:ok, updated} =
      Groups.update(group["jid"], fn g ->
        ps = g["participants"] || []

        new_ps =
          case action do
            "add" ->
              existing = MapSet.new(ps, & &1["jid"])
              additions = Enum.map(requested, &Groups.participant_entry/1)
              ps ++ Enum.reject(additions, &MapSet.member?(existing, &1["jid"]))

            "remove" ->
              Enum.reject(ps, &(&1["jid"] in requested))

            "promote" ->
              Enum.map(ps, fn p -> if p["jid"] in requested, do: Map.put(p, "role", "admin"), else: p end)

            "demote" ->
              Enum.map(ps, fn p -> if p["jid"] in requested, do: Map.put(p, "role", nil), else: p end)
          end

        Map.put(g, "participants", new_ps)
      end)

    response_participants =
      Enum.map(requested, fn jid ->
        entry = Groups.participant_entry(jid)
        Map.put(entry, "role", if(action == "promote", do: "admin", else: nil))
      end)

    response_children = Enum.map(response_participants, &GroupIQ.participant_node(&1, group["addressing_mode"] || "pn"))
    recipients = Enum.uniq(Groups.member_jids(group) ++ Groups.member_jids(updated))
    state = GroupIQ.notify_group(state, updated, recipients, state.jid, [Codec.node(action, %{}, response_children)])

    Logger.info(
      "Session #{state.conn_id}: group #{group["jid"]} #{action} #{inspect(requested)} -> #{length(updated["participants"])} members"
    )

    {:ok, push_iq_result(state, node, [Codec.node(action, %{}, response_children)])}
  end

  # <iq type=set to=<parent>><links><link link_type="sub_group"><group jid=<child>/></link>…</links></iq>
end
