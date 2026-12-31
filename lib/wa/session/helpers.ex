defmodule WA.Session.Helpers do
  @moduledoc """
  Shared transport and node helpers for the `WA.Session.*` protocol modules:
  outbound push + stanza recording, per-device delivery/queueing, target
  expansion, and WABinary node/attribute accessors.
  """

  import WA.Core.JID, only: [is_group_jid: 1]
  require Logger
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Noise
  alias WA.Features.Pairing
  alias WA.Core.Store
  alias WA.Core.Telemetry

  @compile {:inline,
            attr: 2, maybe_attr: 3, group_server_target?: 1, b64: 1, unb64: 1, has_field?: 2}

  @server_jid "s.whatsapp.net"

  def b64(data) when is_binary(data), do: Base.encode64(data)
  def unb64(b64) when is_binary(b64), do: Base.decode64!(b64)
  def unb64(_), do: <<>>

  def group_server_target?(to), do: to in ["@g.us", "g.us"]

  defdelegate strip_device(jid), to: WA.Core.JID

  def push_offline_complete(state) do
    if Map.get(state, :offline_complete_sent) do
      state
    else
      node = %{
        "tag" => "ib",
        "attrs" => %{"from" => @server_jid},
        "children" => [Codec.node("offline", %{"count" => "0"})]
      }

      state
      |> Map.put(:offline_complete_sent, true)
      |> push_out(node)
    end
  end

  def text_content(nil), do: nil
  def text_content(%{"content" => c}) when is_binary(c), do: c

  def text_content(%{"content_b64" => b64}) when is_binary(b64) do
    case Base.decode64(b64) do
      {:ok, bin} -> bin
      :error -> nil
    end
  end

  def text_content(_), do: nil

  def parse_int(nil, default), do: default

  def parse_int(value, default) when is_binary(value) do
    case Integer.parse(value) do
      {n, _} -> n
      :error -> default
    end
  end

  def parse_int(value, _default) when is_integer(value), do: value
  def parse_int(_, default), do: default

  def expand_target(jid) do
    cond do
      WA.Core.JID.device?(jid) ->
        [jid]

      WA.Core.JID.pn?(jid) ->
        phone = phone_part(jid)

        case Accounts.get_account(phone) do
          nil ->
            [jid]

          account ->
            for {idx, _d} <- Enum.sort(account.devices) do
              Accounts.device_jid(phone, idx)
            end
        end

      WA.Core.JID.lid?(jid) ->
        lid_user = jid |> String.split("@", parts: 2) |> hd()

        case Accounts.get_account_by_lid(lid_user) do
          nil ->
            [jid]

          account ->
            lid_int = String.to_integer(lid_user)

            for {idx, _d} <- Enum.sort(account.devices) do
              Accounts.lid_jid(lid_int, idx)
            end
        end

      true ->
        [jid]
    end
  end

  defp target_exists?(jid) when is_binary(jid) do
    if Store.get(:devices, jid) != nil do
      true
    else
      user = WA.Core.JID.user(jid)

      if WA.Core.JID.lid?(jid) do
        WA.Core.Accounts.get_account_by_lid(user) != nil
      else
        WA.Core.Accounts.get_account(user) != nil
      end
    end
  end

  defp target_exists?(_), do: false

  def deliver_one(state, node, target_jid) do
    all_pids =
      Registry.lookup(WA.SessionRegistry, {:jid, target_jid})
      |> Enum.map(&elem(&1, 0))

    pids = Enum.filter(all_pids, &(&1 != self()))

    case pids do
      [pid | _] ->
        Logger.info("Session #{state.conn_id}: delivering #{node["tag"]} to #{target_jid}")
        WA.Session.deliver(pid, node)
        {:ok, state}

      [] when all_pids != [] ->
        # The only online session for this JID is the sender itself (e.g. a
        # group notification echoed to the acting device): nothing to deliver.
        {:ok, state}

      [] ->
        if target_exists?(target_jid) do
          Logger.info(
            "Session #{state.conn_id}: queueing #{node["tag"]} for #{target_jid} (size #{Store.queue_size(target_jid) + 1})"
          )

          _size = Store.enqueue(target_jid, node)
        else
          Logger.debug(
            "Session #{state.conn_id}: dropping #{node["tag"]} for unknown target #{target_jid}"
          )
        end

        state =
          if node["tag"] == "message" do
            is_group = is_group_jid(attr(node, "from") || "")

            receipt_from =
              cond do
                is_group -> attr(node, "from")
                true -> attr(node, "peer_recipient_pn") || strip_device(target_jid)
              end

            extra =
              if(is_binary(receipt_from) and receipt_from != "",
                do: %{"from" => receipt_from},
                else: %{}
              )
              |> Map.merge(if is_group, do: %{"participant" => target_jid}, else: %{})

            receipt =
              Map.merge(
                %{
                  "type" => "server",
                  "class" => "message",
                  "id" => attr(node, "id") || "",
                  "to" => state.jid || target_jid,
                  "t" => Integer.to_string(System.system_time(:second))
                },
                extra
              )

            push_out(state, %{"tag" => "receipt", "attrs" => receipt})
          else
            state
          end

        {:ok, state}
    end
  end

  ## ── Push helpers ────────────────────────────────────────────────────

  # Push one 3-byte length-prefixed frame to the WebSocket.
  def push_frame(state, payload) do
    frame = <<byte_size(payload)::24-big, payload::binary>>
    send(state.ws, {:push, frame})
    Telemetry.record_bytes(:tx, byte_size(frame))
    state
  end

  # Encode + record + push an outbound stanza (records codec latency and size).
  def push_out(state, node) do
    {result, us} = Codec.encode_node_timed(node)

    case result do
      {:ok, bytes} ->
        record(state, :out, node, codec_us: us, bytes: byte_size(bytes))
        {transport, ct} = Noise.transport_encrypt(state.transport, bytes)
        push_frame(%{state | transport: transport}, ct)

      {:error, reason} ->
        Logger.error("Session #{state.conn_id}: node encode failed: #{inspect(reason)}")
        record(state, :out, node)
    end
  end

  def push_iq_result(state, req, children) do
    # w:g2 responses must carry from in domain g.us (group JID or g.us) — WA Web's
    # Smax group parsers assert this (e.g. group create fails otherwise).
    from =
      case attr(req, "xmlns") do
        "w:g2" ->
          case attr(req, "to") do
            to when is_binary(to) and to != "" and to != "@g.us" -> to
            _ -> "g.us"
          end

        _ ->
          @server_jid
      end

    attrs =
      %{
        "type" => "result",
        "id" => attr(req, "id") || "",
        "from" => from,
        "t" => Integer.to_string(System.system_time(:second))
      }
      |> maybe_attr("xmlns", attr(req, "xmlns"))

    response = Codec.node("iq", attrs, children)
    push_out(state, response)
  end

  def push_iq_error(state, req, text, code) do
    response =
      Codec.node(
        "iq",
        %{
          "type" => "error",
          "id" => attr(req, "id") || "",
          "from" => @server_jid,
          "t" => Integer.to_string(System.system_time(:second))
        },
        [
          Codec.node("error", %{"code" => Integer.to_string(code), "text" => text})
        ]
      )

    push_out(state, response)
  end

  ## ── Misc helpers ────────────────────────────────────────────────────

  def record(state, dir, node, opts \\ []) do
    Telemetry.record_stanza(%{
      dir: dir,
      jid: state.jid,
      tag: node["tag"],
      node: node,
      codec_us: Keyword.get(opts, :codec_us, 0),
      bytes: Keyword.get(opts, :bytes, 0)
    })

    if node["tag"] == "message", do: Telemetry.record_message(dir)
    state
  end

  def bin_node(tag, bytes), do: Codec.bin_node(tag, %{}, bytes)

  def text_child(node, tag) do
    case Codec.child(node, tag) do
      nil -> nil
      %{"content" => text} -> text
      %{"content_b64" => _} -> nil
      _ -> nil
    end
  end

  def attr(%{"attrs" => attrs}, key) when is_map(attrs), do: Map.get(attrs, key)
  def attr(_, _), do: nil

  def maybe_attr(attrs, _key, nil), do: attrs
  def maybe_attr(attrs, key, value), do: Map.put(attrs, key, value)

  def has_field?(fields, name), do: is_map_key(fields, name)

  def varint_value(%{"wire" => "varint", "value" => value}) when is_integer(value), do: value

  def varint_value(%{"wire" => "varint", "value" => value}) when is_binary(value),
    do: String.to_integer(value)

  def varint_value(_), do: nil

  def ok_or(nil, reason), do: {:error, reason}
  def ok_or(value, _reason), do: {:ok, value}

  def phone_part(jid), do: WA.Core.JID.user(jid)

  def short_ref(ref), do: binary_part(Pairing.ref_id(ref), 0, 8)

  def random_suffix,
    do:
      Integer.to_string(:rand.uniform(1_000_000)) <>
        "-" <> Integer.to_string(System.unique_integer([:positive]))
end
