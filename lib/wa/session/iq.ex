defmodule WA.Session.IQ do
  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Store
  alias WA.Session.IQ.Business
  alias WA.Session.IQ.Extras
  alias WA.Session.Group.IQ, as: GroupIQ
  alias WA.Session.MEX
  alias WA.Session.IQ.Newsletter, as: NewsletterIQ
  alias WA.Session.IQ.Prekeys
  alias WA.Session.Privacy
  alias WA.Session.IQ.Social
  alias WA.Session.IQ.USync

  def handle_common_iq(state, %{"attrs" => %{"type" => "set"}} = node, _id, "encrypt", _child) do
    Prekeys.encrypt_set(state, node)
  end

  def handle_common_iq(state, node, _id, xmlns, child) do
    case {xmlns, child["tag"]} do
      {"encrypt", "digest"} ->
        Prekeys.digest(state, node)

      {"encrypt", "count"} ->
        count = Prekeys.count(state)

        {:ok,
         push_iq_result(state, node, [Codec.node("count", %{"value" => Integer.to_string(count)})])}

      {"encrypt", "key_fetch"} ->
        {:ok, push_iq_result(state, node, Prekeys.bundle_response(child))}

      {"encrypt", "identity"} ->
        {:ok, push_iq_result(state, node, [Prekeys.identity_keys_node(child)])}

      {"encrypt", _} ->
        # Prekey upload, signed-prekey rotation, or incremental prekey ops.
        Prekeys.encrypt_set(state, node)

      {"usync", "usync"} ->
        {:ok, push_iq_result(state, node, USync.response(state, node))}

      {"w:m", "media_conn"} ->
        {:ok, push_iq_result(state, node, media_conn_response(state))}

      {"abt", "props"} ->
        props =
          Codec.node(
            "props",
            %{
              "protocol" => "1",
              "hash" => "privwa",
              "refresh" => "3600",
              "refresh_id" => "1"
            },
            [
              Codec.node("prop", %{"config_code" => "24467", "config_value" => "1"})
            ]
          )

        {:ok, push_iq_result(state, node, [props])}

      {"privacy", _} ->
        Privacy.handle_privacy_iq(state, node, child)

      {"disappearing_mode", _} ->
        Privacy.handle_disappearing_mode_iq(state, node, child)

      {"status", _} ->
        Privacy.handle_status_iq(state, node, child)

      {"urn:xmpp:whatsapp:push", _} ->
        Privacy.handle_push_iq(state, node, child)

      {"urn:xmpp:whatsapp:dirty", _} ->
        Extras.handle_dirty_iq(state, node, child)

      {"optoutlist", _} ->
        Privacy.handle_optout_iq(state, node, child)

      {"w:biz:catalog", _} ->
        Business.handle_biz_catalog_iq(state, node, child)

      {"w:comms:chat", _} ->
        Extras.handle_psa_chat_iq(state, node, child)

      {"w:b", "cap_evidence"} ->
        Extras.handle_cap_evidence_iq(state, node, child)

      {"spam", _} ->
        Extras.handle_spam_iq(state, node, child)

      {"privatestats", _} ->
        Extras.handle_privatestats_iq(state, node, child)

      {"w:stats", _} ->
        Extras.handle_stats_iq(state, node, child)

      {"w:pay", _} ->
        Extras.handle_pay_iq(state, node, child)

      {"w:biz:msg_feedback", _} ->
        Extras.handle_msg_feedback_iq(state, node, child)

      {"w:comms", _} ->
        Extras.handle_comms_iq(state, node, child)

      {"waffle", _} ->
        Extras.handle_waffle_iq(state, node, child)

      {"urn:xmpp:whatsapp:account", _} ->
        Extras.handle_account_iq(state, node, child)

      {"w:qr", _} ->
        Social.handle_qr_iq(state, node, child)

      {"bot", _} ->
        Social.handle_bot_iq(state, node, child)

      {"tos", _} ->
        Social.handle_tos_iq(state, node, child)

      {"passive", mode} when mode in ["active", "passive"] ->
        state = push_iq_result(state, node, [Codec.node(mode)])

        state =
          if mode == "active" do
            WA.Session.Helpers.push_offline_complete(state)
          else
            state
          end

        {:ok, state}

      {"w:g2", _} ->
        GroupIQ.handle_group_iq(state, node, child)

      {"w:sync:app:state", _} ->
        WA.Session.IQ.AppStateSync.handle_iq(state, node, child)

      {ns, "blocklist"} when ns in ["w:biz", "blocklist"] ->
        Social.handle_blocklist_iq(state, node, child)

      {"blocklist", _} ->
        Social.handle_blocklist_iq(state, node, child)

      {"w:profile:picture", _} ->
        Social.handle_picture_iq(state, node, child)

      {"w:mex", _} ->
        MEX.handle_mex_iq(state, node, child)

      {"fb:thrift_iq", "linked_accounts"} ->
        {:ok, push_iq_result(state, node, [Codec.node("linked_accounts")])}

      {"fb:thrift_iq", _} ->
        Business.handle_fb_iq(state, node, child)

      {"w:biz", "features"} ->
        {:ok, push_iq_result(state, node, Social.business_eligibility_children(child))}

      {"w:biz", "business_profile"} ->
        Business.handle_business_profile_iq(state, node, child)

      {"w:biz", _} ->
        Business.handle_biz_iq(state, node, child)

      {"newsletter", _} ->
        NewsletterIQ.handle_iq(state, node, child)

      {"fbid:devices", _} ->
        WA.Session.IQ.Misc.handle_fbid_devices_iq(state, node, child)

      _ ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  ## ── Media connection (xmlns="w:m") ───────────────────────────────────

  defp media_conn_response(state) do
    auth = Base.url_encode64(:crypto.strong_rand_bytes(12), padding: false)
    host = WA.Features.Media.url_host_for_state(state)

    media_types =
      ~w(image audio video document ptt gif sticker md-msg-hist md-app-state
         newsletter thumbnail-image thumbnail-document thumbnail-video
         thumbnail-link thumbnail-gif biz-cover-photo profile thumbnail-profile
         group-history sticker-pack thumbnail-sticker-pack product
         product-catalog-image music-artwork newsletter-music-artwork
         chat-wallpaper-image)

    uploads = Enum.map(media_types, &Codec.node(&1))
    downloads = Enum.map(media_types, &Codec.node(&1))

    web? = state[:peer_ip] == nil

    _ = web?

    host_attrs =
      %{"hostname" => host, "type" => "primary"}
      |> Map.put("maxContentLengthBytes", "134217728")

    [
      Codec.node(
        "media_conn",
        %{"auth" => auth, "ttl" => "3600", "auth_ttl" => "3600", "max_buckets" => "1"},
        [
          Codec.node(
            "host",
            host_attrs,
            [
              Codec.node("upload", %{}, uploads),
              Codec.node("download", %{}, downloads)
            ]
          )
        ]
      )
    ]
  end

  def key_index_list_node(account) do
    stored = Store.get(:config, "key_index_list:" <> account.phone)

    cond do
      is_map(stored) and is_binary(stored["bytes"]) and stored["bytes"] != "" ->
        ts = stored["ts"] || Integer.to_string(System.system_time(:second))

        Codec.bin_node(
          "key-index-list",
          %{"ts" => to_string(ts)},
          Base.decode64!(stored["bytes"])
        )

      client_owned_primary?(account) ->
        nil

      true ->
        synthesize_key_index_list(account)
    end
  end

  defp client_owned_primary?(account) do
    case Map.get(account.devices || %{}, 0) do
      %{"identity_pub" => pub} when is_binary(pub) and pub != "" ->
        true

      _ ->
        # A real primary may not have uploaded its identity into the device
        # record yet (older sessions); an uploaded prekey bundle with an
        # identity key proves the device owns its own identity keypair.
        primary_jid = Accounts.device_jid(account.phone, 0)

        case Store.get(:signal, "prekeybundle:" <> primary_jid) do
          %{"identity" => id} when is_binary(id) and id != "" -> true
          _ -> false
        end
    end
  end

  defp synthesize_key_index_list(account) do
    now = System.system_time(:second)

    indexes =
      [0 | Enum.map(account.devices || %{}, fn {idx, _d} -> idx end)]
      |> Enum.uniq()
      |> Enum.sort()

    current = List.last(indexes) || 0

    {:ok, details} =
      Codec.encode_proto("ADVKeyIndexList", %{
        # ADVKeyIndexList.rawId is UINT32 (NOT the 64-bit LID user).
        "rawId" => varint(:rand.uniform(4_294_967_000)),
        "timestamp" => varint(now),
        "currentIndex" => varint(current),
        "validIndexes" => Enum.map(indexes, &varint/1)
      })

    signature = WA.Core.Crypto.sign_xeddsa!(account.identity.private, <<6, 2>> <> details)

    {:ok, signed} =
      Codec.encode_proto("ADVSignedKeyIndexList", %{
        "details" => bytes(details),
        "accountSignature" => bytes(signature)
      })

    Codec.bin_node("key-index-list", %{"ts" => Integer.to_string(now)}, signed)
  end

  defp bytes(data), do: %{"wire" => "bytes", "value" => Base.encode64(data)}
  defp varint(value), do: %{"wire" => "varint", "value" => value}
end
