defmodule WA.Session.Dispatch do
  @moduledoc """
  Decoded node dispatch: stanza routing, IQ get/set/result handling and the
  `xmlns="md"` pairing/device-management entry points.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Session.IQ
  alias WA.Session.LinkCode
  alias WA.Session.IQ.Prekeys
  alias WA.Session.Presence
  alias WA.Session.Routing

  def handle_node(%{identity_pending: pending} = state, node) when pending != nil do
    case node do
      %{"tag" => "iq"} = iq ->
        xmlns = attr(iq, "xmlns") || ""
        type = attr(iq, "type") || "get"
        child = List.first(Codec.children(iq)) || %{"tag" => ""}

        cond do
          xmlns == "encrypt" and type == "get" and child["tag"] == "digest" ->
            # Force a fresh prekey upload from a legacy device awaiting
            # identity verification.
            {:ok, push_iq_error(state, iq, "item-not-found", 404)}

          xmlns == "encrypt" and type == "get" and child["tag"] == "count" ->
            {:ok, push_iq_result(state, iq, [Codec.node("count", %{"value" => "0"})])}

          xmlns == "encrypt" and type == "get" and
              child["tag"] in ["key", "key_fetch", "identity"] ->
            {:ok, push_iq_error(state, iq, "not-authorized", 401)}

          xmlns in ["encrypt", "passive", "w:p"] ->
            handle_iq(state, iq)

          true ->
            {:ok, push_iq_result(state, iq, [])}
        end

      _ ->
        {:ok, state}
    end
  end

  ## ── Decoded node dispatch ────────────────────────────────────────────

  def handle_node(state, %{"tag" => "iq"} = node), do: handle_iq(state, node)

  def handle_node(state, %{"tag" => tag} = node)
      when tag in ["message", "receipt", "chatstate"] do
    Routing.handle_stanza(state, node)
  end

  def handle_node(state, %{"tag" => "status"} = node) do
    Routing.handle_status_stanza(state, node)
  end

  def handle_node(state, %{"tag" => "ack"} = node), do: Routing.handle_ack(state, node)

  def handle_node(state, %{"tag" => "presence"} = node), do: Presence.handle_node(state, node)

  def handle_node(state, %{"tag" => "call"} = node), do: handle_call_stub(state, node)

  def handle_node(state, %{"tag" => "notification"} = node) do
    case attr(node, "to") do
      to when is_binary(to) and to != "" -> Presence.relay_notification(state, node, to)
      _ -> {:ok, state}
    end
  end

  def handle_node(state, %{"tag" => "ib"}) do
    # Accepted but not routed (server-originated pushes are not simulated).
    Logger.debug("Session #{state.conn_id}: ignoring ib from client")
    {:ok, state}
  end

  def handle_node(state, node) do
    Logger.debug("Session #{state.conn_id}: unhandled node #{node["tag"]}")
    {:ok, state}
  end

  # Stub for 1:1 calls: no callee exists, so answer an <offer> with a
  # <terminate reason="timeout"/> back to the caller.
  defp handle_call_stub(state, node) do
    id = attr(node, "id") || ""
    to = attr(node, "to")
    from = attr(node, "from") || state.jid || ""
    has_offer = Enum.any?(Codec.children(node), &(&1["tag"] == "offer"))

    if has_offer and is_binary(to) and to != "" do
      terminate =
        Codec.node(
          "call",
          %{
            "id" => id,
            "from" => to,
            "to" => from,
            "t" => Integer.to_string(System.system_time(:second))
          },
          [Codec.node("terminate", %{"reason" => "timeout"})]
        )

      {:ok, push_out(state, terminate)}
    else
      {:ok, state}
    end
  end

  # Presence handling:
  #   * subscribe / unsubscribe  → subscription table + immediate presence reply
  #   * available / unavailable  → store state, broadcast to subscribers, sync
  #                                to the sender's own other devices
  #   * anything else            → relay to the addressed user's devices

  ## ── IQ handling ──────────────────────────────────────────────────────

  defp handle_iq(state, node) do
    id = attr(node, "id") || ""
    type = attr(node, "type") || "get"
    xmlns = attr(node, "xmlns") || ""

    case type do
      "set" ->
        handle_iq_set(state, node, id, xmlns)

      "get" ->
        handle_iq_get(state, node, id, xmlns)

      "result" ->
        handle_iq_result(state, node, id)

      "error" ->
        err_children =
          node
          |> Codec.children()
          |> Enum.map(fn c -> %{tag: c["tag"], attrs: c["attrs"]} end)

        Logger.warning(
          "Session #{state.conn_id}: client IQ error id=#{id} xmlns=#{xmlns} #{inspect(err_children)}"
        )

        {:ok, state}

      _ ->
        {:ok, state}
    end
  end

  defp handle_iq_set(state, node, id, xmlns) do
    child = List.first(Codec.children(node)) || %{"tag" => ""}

    cond do
      xmlns == "md" and child["tag"] == "link_code_companion_reg" ->
        LinkCode.handle_link_code(state, node, child, id)

      xmlns == "md" and child["tag"] == "pair-device" ->
        LinkCode.handle_pair_device(state, node, child)

      xmlns == "md" and child["tag"] == "key-index-list" ->
        LinkCode.store_key_index_list(state.phone, child)
        {:ok, push_iq_result(state, node, [])}

      xmlns == "md" and child["tag"] == "remove-companion-device" ->
        LinkCode.handle_remove_companion_device(state, node, child)

      xmlns == "md" ->
        # Other md sets (e.g. stale pair-device echoes) — plain result.
        {:ok, push_iq_result(state, node, [])}

      true ->
        IQ.handle_common_iq(state, node, id, xmlns, child)
    end
  end

  defp handle_iq_get(state, node, id, xmlns) do
    child = List.first(Codec.children(node)) || %{"tag" => ""}

    cond do
      xmlns == "encrypt" and child["tag"] in ["key", "key_fetch"] ->
        bundle_children = Prekeys.bundle_response(child)
        state = Prekeys.notify_low_prekeys(state, child)
        {:ok, push_iq_result(state, node, bundle_children)}

      xmlns == "md" and child["tag"] == "ref" ->
        {:ok,
         push_iq_result(state, node, [Codec.bin_node("ref", %{}, :crypto.strong_rand_bytes(16))])}

      xmlns == "md" and child["tag"] == "link_code_companion_reg" and
          attr(child, "stage") == "get_country_code" ->
        {:ok, push_iq_result(state, node, [Codec.node("country_code", %{"iso" => "US"})])}

      true ->
        IQ.handle_common_iq(state, node, id, xmlns, child)
    end
  end

  # Both get (count query) and set (upload) land here for the namespaces that
  # only need a stub result.

  defp handle_iq_result(state, node, id) do
    if state.pending_pair_success_id && id == state.pending_pair_success_id do
      store_device_signature(state, node)

      Logger.info(
        "Session #{state.conn_id}: pair-device-sign received for #{state.pair_ref && short_ref(state.pair_ref)}"
      )

      Process.send_after(self(), {:close_after_pair, node |> attr("from") || ""}, 250)
    end

    {:ok, state}
  end

  # <iq type=result id=ps-…><pair-device-sign><device-identity key-index=…>
  #   ADVSignedDeviceIdentity(details, accountSignature, deviceSignature)
  # </device-identity></pair-device-sign></iq>
  # Merge the device signature with the server-issued account signature/key so
  # the full identity can be served in prekey bundles.
  defp store_device_signature(state, node) do
    sign = Codec.child(node, "pair-device-sign")
    bytes = sign && Codec.child_content(sign, "device-identity")
    jid = state.pair_device_jid || state.jid

    if jid && is_binary(bytes) && byte_size(bytes) > 0 do
      case Accounts.put_device_signature(jid, bytes) do
        :ok ->
          Logger.info("Session #{state.conn_id}: stored device-identity signature for #{jid}")

        {:error, reason} ->
          Logger.warning(
            "Session #{state.conn_id}: device-identity merge failed: #{inspect(reason)}"
          )
      end
    end

    :ok
  end
end
