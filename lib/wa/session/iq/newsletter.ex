defmodule WA.Session.IQ.Newsletter do
  @moduledoc """
  Channel (`@newsletter`) IQs and updates:
    * `newsletter` namespace: `messages` history, `message_updates`, live updates
    * `receipt type="view"` -> increment view counters + ack
    * channel reaction `<message type="reaction">` -> update reaction counters
    * pushes `<notification type="newsletter"><live_updates><messages>` to
      subscribers when counters change
  """

  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Features.Newsletters
  def handle_iq(state, node, child) do
    cond do
      child["tag"] == "messages" ->
        jid = attr(child, "jid") || attr(node, "to") || ""
        count = parse_int(attr(child, "count"), 20)
        before = parse_int(attr(child, "before"), 0)

        msgs =
          Newsletters.messages(jid)
          |> then(fn list ->
            if before > 0 do
              Enum.filter(list, fn m -> (m["server_id"] || 0) < before end)
            else
              list
            end
          end)
          |> then(fn list -> Enum.take(Enum.reverse(list), count) |> Enum.reverse() end)

        nodes = Enum.map(msgs, &Newsletters.message_node/1)
        {:ok, push_iq_result(state, node, [Codec.node("messages", %{}, nodes)])}

      child["tag"] == "message_updates" ->
        jid = attr(node, "to") || attr(child, "jid") || ""
        msgs = Newsletters.messages(jid) |> Enum.take(-20)
        nodes = Enum.map(msgs, &Newsletters.message_node/1)

        {:ok,
         push_iq_result(state, node, [
           Codec.node("message_updates", %{}, [Codec.node("messages", %{}, nodes)])
         ])}

      child["tag"] == "live_updates" ->
        {:ok, push_iq_result(state, node, [Codec.node("live_updates", %{"duration" => "300"})])}

      child["tag"] == "statuses" ->
        # Channel statuses are not stored separately from channel messages.
        {:ok, push_iq_result(state, node, [Codec.node("statuses")])}

      child["tag"] == "status_updates" ->
        {:ok,
         push_iq_result(state, node, [
           Codec.node("status_updates", %{}, [Codec.node("statuses")])
         ])}

      child["tag"] in ["question_responses", "my_question_responses"] ->
        # Responses are repeated <question_response> children; none stored.
        {:ok, push_iq_result(state, node, [])}

      child["tag"] == "my_addons" ->
        if attr(child, "type") == "status" do
          {:ok,
           push_iq_result(state, node, [
             Codec.node("my_addons", %{"type" => "status"}, [Codec.node("statuses")])
           ])}
        else
          {:ok,
           push_iq_result(state, node, [
             Codec.node("my_addons", %{}, [Codec.node("messages")])
           ])}
        end

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  # <receipt to=<newsletter> type="view" id=<reqID>><list><item server_id=…/>…</list></receipt>
  def handle_view_receipt(state, node) do
    jid = attr(node, "to") || ""
    req_id = attr(node, "id") || ""

    ids =
      Codec.children(node)
      |> Enum.filter(&(&1["tag"] == "list"))
      |> Enum.flat_map(fn l -> Codec.children(l) end)
      |> Enum.filter(&(&1["tag"] == "item"))
      |> Enum.map(fn i -> parse_int(attr(i, "server_id"), 0) end)
      |> Enum.reject(&(&1 == 0))

    if jid != "" and ids != [] do
      _ = Newsletters.mark_viewed(jid, ids)
      state = notify_live_updates(state, jid, ids)
      ack = ack_node(req_id, "view", jid)
      {:ok, push_out(state, ack)}
    else
      ack = ack_node(req_id, "view", jid)
      {:ok, push_out(state, ack)}
    end
  end

  # <message to=<newsletter> type="reaction" server_id=…><reaction code=…/></message>
  def handle_reaction_message(state, node, jid) do
    server_id = parse_int(attr(node, "server_id"), 0)
    reaction_child = Enum.find(Codec.children(node), &(&1["tag"] == "reaction"))
    code = (reaction_child && attr(reaction_child, "code")) || ""

    code =
      if attr(node, "edit") in ["sender_revoke", "admin_revoke"] do
        ""
      else
        code
      end

    if server_id > 0 and Newsletters.get(jid) do
      _ = Newsletters.react(jid, server_id, code)
      notify_live_updates(state, jid, [server_id])
    else
      state
    end
  end

  defp ack_node(req_id, type, jid) do
    Codec.node("ack", %{
      "id" => req_id,
      "class" => "receipt",
      "type" => type,
      "to" => jid,
      "t" => Integer.to_string(System.system_time(:second))
    })
  end

  # Push updated message observations to every subscribed device.
  def notify_live_updates(state, jid, server_ids) do
    case Newsletters.get(jid) do
      nil ->
        state

      newsletter ->
        id_set = MapSet.new(Enum.map(server_ids, &to_string/1))

        entries =
          Newsletters.messages(jid)
          |> Enum.filter(fn m ->
            id_set == MapSet.new() or MapSet.member?(id_set, to_string(m["server_id"]))
          end)

        if entries == [] do
          state
        else
          now = Integer.to_string(System.system_time(:second))

          notif =
            Codec.node(
              "notification",
              %{
                "id" => "nl-" <> random_suffix(),
                "type" => "newsletter",
                "from" => jid,
                "t" => now
              },
              [
                Codec.node("live_updates", %{}, [
                  Codec.node("messages", %{}, Enum.map(entries, &Newsletters.message_node/1))
                ])
              ]
            )

          Enum.reduce(Newsletters.subscriber_device_jids(newsletter), state, fn dev, acc ->
            {:ok, acc} = deliver_one(acc, notif, dev)
            acc
          end)
        end
    end
  end
end
