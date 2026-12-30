defmodule WA.Session.IQ.Prekeys do
  @moduledoc """
  Prekey bundles, signed-prekey validation and the `encrypt` namespace:
  digest, count, prekey upload/rotation, bundle fetch and low-prekey notices.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Store

  @server_jid "s.whatsapp.net"
  @default_server_count 0
  @low_prekey_threshold 5

  def notify_low_prekeys(state, key_node) do
    key_node
    |> Codec.children()
    |> Enum.filter(&(&1["tag"] == "user"))
    |> Enum.reduce(state, fn u, acc ->
      canonical = canonical_device_jid(attr(u, "jid") || "")

      case Store.get(:signal, "prekeybundle:" <> canonical) do
        %{"keys" => keys} when is_list(keys) ->
          remaining = length(keys)

          if remaining < @low_prekey_threshold do
            notif =
              Codec.node(
                "notification",
                %{
                  "id" => "enc-" <> random_suffix(),
                  "type" => "encrypt",
                  "from" => @server_jid,
                  "t" => Integer.to_string(System.system_time(:second))
                },
                [Codec.node("count", %{"value" => Integer.to_string(remaining)})]
              )

            Registry.lookup(WA.SessionRegistry, {:jid, canonical})
            |> Enum.map(&elem(&1, 0))
            |> Enum.each(&WA.Session.deliver(&1, notif))

            acc
          else
            acc
          end

        _ ->
          acc
      end
    end)
  end



  ## ── Prekey store / serve ─────────────────────────────────────────────

  def count(state) do
    if state.jid do
      case Store.get(:signal, "prekeybundle:" <> state.jid) do
        %{"keys" => keys} when is_list(keys) -> length(keys)
        _ -> Store.get(:signal, "prekeys:" <> state.jid) || @default_server_count
      end
    else
      @default_server_count
    end
  end

  # Encrypt upload (set):
  #   <registration>4</registration><type>1</type><identity>32</identity>
  #   <list><key><id>3</id><value>32</value></key>…</list>
  #   <skey><id>3</id><value>32</value><signature>64</signature></skey>
  # <iq get xmlns="encrypt"><identity><user jid=…/>…</identity></iq>
  def identity_keys_node(child) do
    users =
      Codec.children(child)
      |> Enum.filter(&(&1["tag"] == "user"))
      |> Enum.map(fn u ->
        jid = attr(u, "jid") || ""
        phone = phone_part(jid)
        account = Accounts.get_account(phone)

        device_pub =
          case Store.get(:devices, canonical_device_jid(jid)) do
            %{"identity_pub" => pub} when is_binary(pub) and pub != "" -> Base.decode64!(pub)
            _ -> nil
          end

        key =
          cond do
            is_binary(device_pub) and byte_size(device_pub) == 32 -> device_pub
            account != nil and is_binary(account.identity.public) -> account.identity.public
            true -> <<>>
          end

        Codec.node("user", %{"jid" => jid}, [
          Codec.bin_node("identity", %{}, key),
          Codec.bin_node("type", %{}, <<5>>)
        ])
      end)

    Codec.node("list", %{}, users)
  end

  def digest(state, node) do
    bundle = state.jid && Store.get(:signal, "prekeybundle:" <> state.jid)

    case bundle do
      %{"identity" => identity_b64, "skey" => %{} = skey, "registration" => reg_b64}
      when is_binary(identity_b64) and is_binary(reg_b64) ->
        identity = unb64(identity_b64)
        reg = unb64(reg_b64)
        skey_id = unb64(skey["id"])
        skey_value = unb64(skey["value"])
        skey_sig = unb64(skey["signature"])
        keys = bundle["keys"] || []
        key_ids = Enum.map(keys, &unb64(&1["id"]))
        key_values = Enum.map(keys, &unb64(&1["value"]))
        hash = :crypto.hash(:sha, identity <> skey_value <> skey_sig <> IO.iodata_to_binary(key_values))

        digest =
          Codec.node("digest", %{}, [
            bin_node("registration", reg),
            bin_node("identity", identity),
            Codec.node("skey", %{}, [
              bin_node("id", skey_id),
              bin_node("value", skey_value),
              bin_node("signature", skey_sig)
            ]),
            Codec.node("list", %{}, Enum.map(key_ids, &bin_node("id", &1))),
            bin_node("hash", hash)
          ])

        {:ok, push_iq_result(state, node, [digest])}

      _ ->
        {:ok, push_iq_error(state, node, "item-not-found", 404)}
    end
  end

  # Encrypt set dispatch:
  #   * `<rotate><skey>…`          → rotate the stored signed prekey in place
  #   * `<op mode="add|delete|set">` → incremental prekey add/delete/set
  #   * full bundle upload          → store_prekeys/2
  def encrypt_set(state, node) do
    cond do
      Codec.child(node, "rotate") != nil ->
        rotate_signed_prekey(state, node)

      Codec.child(node, "op") != nil ->
        handle_prekey_op(state, node)

      state.identity_pending != nil ->
        # Legacy device awaiting identity verification: check the uploaded
        # identity *before* persisting the bundle or acknowledging the IQ.
        case pending_identity_upload(state, node) do
          :wait ->
            {:ok, push_iq_result(state, node, [])}

          :mismatch ->
            Logger.warning("Session #{state.conn_id}: identity verification failed (mismatch)")
            failure = Codec.node("failure", %{"reason" => "401"})
            {:stop, push_out(state, failure)}

          :ok ->
            case store_prekeys(state, node) do
              :ok ->
                case Accounts.bind_noise_after_identity(
                       state.jid,
                       Base.encode64(state.noise_client_static),
                       state.identity_pending
                     ) do
                  :ok ->
                    Logger.info("Session #{state.conn_id}: legacy device identity verified for #{state.jid}")
                    state = %{state | identity_pending: nil}
                    state = WA.Session.Provisioning.provision(state)
                    {:ok, state} = WA.Session.Routing.Delivery.drain_queue(state)
                    {:ok, push_iq_result(state, node, [])}

                  {:error, reason} ->
                    Logger.warning("Session #{state.conn_id}: identity bind failed: #{inspect(reason)}")
                    failure = Codec.node("failure", %{"reason" => "401"})
                    {:stop, push_out(state, failure)}
                end

              {:error, reason} ->
                Logger.warning("Session #{state.conn_id}: pending prekey upload rejected: #{inspect(reason)}")
                failure = Codec.node("failure", %{"reason" => "401"})
                {:stop, push_out(state, failure)}
            end
        end

      true ->
        case store_prekeys(state, node) do
          :ok -> {:ok, push_iq_result(state, node, [])}
          {:error, reason} ->
            Logger.warning("Session #{state.conn_id}: prekey upload rejected: #{inspect(reason)}")
            {:ok, push_iq_error(state, node, "not-authorized", 401)}
        end
    end
  end

  defp pending_identity_upload(state, node) do
    case Codec.child_content(node, "identity") do
      b when is_binary(b) and byte_size(b) == 32 ->
        if Base.encode64(b) == state.identity_pending, do: :ok, else: :mismatch

      _ ->
        :wait
    end
  end

  # <rotate><skey><id>3</id><value>32</value><signature>64</signature></skey></rotate>
  defp rotate_signed_prekey(state, node) do
    rotate = Codec.child(node, "rotate")
    skey = rotate && Codec.child(rotate, "skey")

    if state.jid && skey do
      case Store.get(:signal, "prekeybundle:" <> state.jid) do
        %{} = bundle ->
          new_skey = %{
            "id" => b64(Codec.child_content(skey, "id") || <<>>),
            "value" => b64(Codec.child_content(skey, "value") || <<>>),
            "signature" => b64(Codec.child_content(skey, "signature") || <<>>)
          }

          if byte_size(Base.decode64!(new_skey["value"])) == 32 do
            :ok = Store.put(:signal, "prekeybundle:" <> state.jid, Map.put(bundle, "skey", new_skey))
          end

        _ ->
          :ok
      end
    end

    {:ok, push_iq_result(state, node, [])}
  end

  # <op mode="add|delete|set" …/> with sibling <list><key><id/><value/></key></list>
  # and optional <pq_list><key><id/><value/><signature/></key></pq_list>.
  defp handle_prekey_op(state, node) do
    if state.jid do
      op = Codec.child(node, "op")
      mode = attr(op, "mode") || "add"

      bundle =
        Store.get(:signal, "prekeybundle:" <> state.jid) ||
          %{
            "registration" => b64(<<>>),
            "type" => b64(<<5>>),
            "identity" => b64(<<>>),
            "skey" => %{"id" => b64(<<>>), "value" => b64(<<>>), "signature" => b64(<<>>)},
            "keys" => []
          }

      incoming = key_list(Codec.child(node, "list"), false)
      current = bundle["keys"] || []

      keys =
        case mode do
          "add" ->
            current ++ Enum.reject(incoming, fn k -> Enum.any?(current, &(&1["id"] == k["id"])) end)

          "delete" ->
            ids = key_ids(Codec.child(node, "list"))
            Enum.reject(current, &(&1["id"] in ids))

          "set" ->
            incoming

          _ ->
            current
        end

      pq_current = bundle["pq_keys"] || []
      pq_incoming = key_list(Codec.child(node, "pq_list"), true)

      pq_keys =
        case mode do
          "delete" ->
            ids = key_ids(Codec.child(node, "pq_list"))
            Enum.reject(pq_current, &(&1["id"] in ids))

          "add" ->
            pq_current ++ Enum.reject(pq_incoming, fn k -> Enum.any?(pq_current, &(&1["id"] == k["id"])) end)

          "set" ->
            pq_incoming

          _ ->
            pq_current
        end

      bundle =
        if is_binary(Codec.child_content(node, "identity")) and Codec.child(node, "skey") != nil do
          bundle
          |> Map.put("registration", b64(Codec.child_content(node, "registration") || <<>>))
          |> Map.put("type", b64(Codec.child_content(node, "type") || <<>>))
          |> Map.put("identity", b64(Codec.child_content(node, "identity")))
          |> Map.put(
            "skey",
            %{
              "id" => b64(Codec.child_content(Codec.child(node, "skey"), "id") || <<>>),
              "value" => b64(Codec.child_content(Codec.child(node, "skey"), "value") || <<>>),
              "signature" => b64(Codec.child_content(Codec.child(node, "skey"), "signature") || <<>>)
            }
          )
        else
          bundle
        end

      bundle = bundle |> Map.put("keys", keys) |> Map.put("pq_keys", pq_keys)
      :ok = Store.put(:signal, "prekeybundle:" <> state.jid, bundle)
      :ok = Store.put(:signal, "prekeys:" <> state.jid, length(keys))
    end

    {:ok, push_iq_result(state, node, [])}
  end

  defp key_ids(nil), do: []

  defp key_ids(list) do
    Codec.children(list)
    |> Enum.filter(&(&1["tag"] == "key"))
    |> Enum.map(&b64(Codec.child_content(&1, "id") || <<>>))
    |> Enum.reject(&(&1 == ""))
  end

  defp key_list(nil, _with_sig), do: []

  defp key_list(list, with_sig) do
    Codec.children(list)
    |> Enum.filter(&(&1["tag"] == "key"))
    |> Enum.map(fn k ->
      base = %{
        "id" => b64(Codec.child_content(k, "id") || <<>>),
        "value" => b64(Codec.child_content(k, "value") || <<>>)
      }

      if with_sig,
        do: Map.put(base, "signature", b64(Codec.child_content(k, "signature") || <<>>)),
        else: base
    end)
    |> Enum.filter(fn k -> byte_size(Base.decode64!(k["value"])) == 32 end)
  end

  defp store_prekeys(state, node) do
    if state.jid do
      list = Codec.child(node, "list")
      skey = Codec.child(node, "skey")
      identity = Codec.child_content(node, "identity")

      if skey && is_binary(identity) && byte_size(identity) == 32 do
        skey_value = Codec.child_content(skey, "value") || <<>>
        skey_sig = Codec.child_content(skey, "signature") || <<>>

        # The signed prekey must carry a valid XEdDSA signature by the device's
        # identity key (message = 0x05 || skey_pub), otherwise anyone who read
        # the public identity key could upload their own bundle as the device.
        valid_signature? =
          byte_size(skey_value) == 32 and byte_size(skey_sig) == 64 and
            (Codec.verify_xeddsa(identity, <<5>> <> skey_value, skey_sig) or
               Codec.verify_xeddsa(identity, skey_value, skey_sig))

        if valid_signature? do
        keys =
          case list do
            nil ->
              []

            list ->
              Codec.children(list)
              |> Enum.filter(&(&1["tag"] == "key"))
              |> Enum.map(fn k ->
                %{"id" => b64(Codec.child_content(k, "id") || <<>>), "value" => b64(Codec.child_content(k, "value") || <<>>)}
              end)
              |> Enum.filter(&(byte_size(Base.decode64!(&1["value"])) == 32))
          end

        bundle = %{
          "registration" => b64(Codec.child_content(node, "registration") || <<>>),
          "type" => b64(Codec.child_content(node, "type") || <<>>),
          "identity" => b64(identity),
          "skey" => %{
            "id" => b64(Codec.child_content(skey, "id") || <<>>),
            "value" => b64(Codec.child_content(skey, "value") || <<>>),
            "signature" => b64(Codec.child_content(skey, "signature") || <<>>)
          },
          "keys" => keys
        }

        :ok = Store.put(:signal, "prekeybundle:" <> state.jid, bundle)
        :ok = Store.put(:signal, "prekeys:" <> state.jid, length(keys))

        _ = Accounts.put_device_identity_pub(state.jid, b64(identity))
        :ok
        else
          Logger.warning("Session #{state.conn_id}: rejected prekey upload from #{state.jid}: invalid signed-prekey signature")
          {:error, :invalid_signed_prekey}
        end
      else
        :ok
      end
    else
      :ok
    end
  end

  # Encrypt get (key bundle fetch):
  #   <key><user jid="X:1@s.whatsapp.net" reason="identity"/>…</key>
  # Response: <list><user jid="…">registration/type/identity/skey/key/device-identity</user>…</list>
  # One one-time prekey is consumed per fetch.
  def bundle_response(key_node) do
    users =
      Codec.children(key_node)
      |> Enum.filter(&(&1["tag"] == "user"))
      |> Enum.flat_map(fn u ->
        jid = attr(u, "jid") || ""

        jid
        |> expand_target()
        |> Enum.map(&prekey_user_node/1)
      end)

    [Codec.node("list", %{}, users)]
  end

  defp prekey_user_node(jid) do
    # Bundles and device identities are stored under the device's phone-number
    # JID; a fetch may address the same device by its LID JID instead.
    canonical = canonical_device_jid(jid)
    device = Store.get(:devices, canonical)

    # Companion-link race: right after pair-device-sign the primary adds the
    # new companion device and immediately fetches its prekey bundle (to send
    # the history-sync protocol message over Signal). The companion, however,
    # only uploads its prekeys after it logs in on the post-pairing session
    # (typically 1-2s later). A 404 here is permanent on the primary: its
    # SendPeerMessageJob stays "AxolotlMultiDeviceSessionRequirement not met"
    # and the link dialog hangs on "Logging in…". So when the device is known
    # but has no bundle yet, wait briefly for the upload to land.
    bundle =
      Store.get(:signal, "prekeybundle:" <> canonical) ||
        await_prekey_bundle(canonical, device) ||
        primary_bundle(canonical)

    if bundle == nil do
      Codec.node("user", %{"jid" => jid}, [
        Codec.node("error", %{"code" => "404", "text" => "item-not-found"})
      ])
    else
      Logger.info("prekey bundle #{canonical} served (signed-prekey-only, #{length(bundle["keys"] || [])} uploaded keys unused)")

      skey = bundle["skey"]

      base_children = [
        bin_node("registration", unb64(bundle["registration"])),
        bin_node("type", unb64(bundle["type"])),
        bin_node("identity", unb64(bundle["identity"])),
        Codec.node("skey", %{}, [
          bin_node("id", unb64(skey["id"])),
          bin_node("value", unb64(skey["value"])),
          bin_node("signature", unb64(skey["signature"]))
        ])
      ]

      key_children = []

      identity_children =
        if device && is_binary(device["device_identity"]) do
          [bin_node("device-identity", Base.decode64!(device["device_identity"]))]
        else
          []
        end

      children = base_children ++ key_children ++ identity_children

      Codec.node("user", %{"jid" => jid}, children)
    end
  end

  defp primary_bundle(canonical) do
    case String.split(canonical, "@", parts: 2) do
      [user, "s.whatsapp.net"] ->
        if WA.Core.JID.device?(user) do
          nil
        else
          case Accounts.get_account(user) do
            nil -> nil
            account -> build_primary_bundle(account, user)
          end
        end

      _ ->
        nil
    end
  end

  defp build_primary_bundle(account, phone) do
    key = "primary_prekey:" <> phone

    rec =
      case Store.get(:config, key) do
        nil -> create_primary_prekey(account, phone, key)
        existing -> existing
      end

    %{
      "registration" => rec["registration"],
      "type" => Base.encode64(<<5>>),
      "identity" => Base.encode64(account.identity.public),
      "skey" => %{"id" => rec["id"], "value" => rec["value"], "signature" => rec["signature"]},
      "keys" => []
    }
  end

  defp create_primary_prekey(account, phone, key) do
    kp = WA.Noise.generate_keypair()
    signature = WA.Core.Crypto.sign_xeddsa!(account.identity.private, <<5>> <> kp.public)
    registration = :crypto.strong_rand_bytes(4)

    rec = %{
      "registration" => Base.encode64(registration),
      "id" => Base.encode64(<<0, 0, 1>>),
      "value" => Base.encode64(kp.public),
      "signature" => Base.encode64(signature)
    }

    :ok = Store.put(:config, key, rec)
    Logger.info("Primary prekey bundle synthesized for #{phone}")
    rec
  end

  # Wait up to ~10s for a freshly paired companion device to upload its
  # prekey bundle (see prekey_user_node/1). Only waits for devices the server
  # actually knows about; unknown JIDs still get an immediate 404.
  defp await_prekey_bundle(_canonical, nil), do: nil

  defp await_prekey_bundle(canonical, _device) do
    key = "prekeybundle:" <> canonical

    Enum.reduce_while(1..100, nil, fn _i, _acc ->
      case Store.get(:signal, key) do
        nil ->
          Process.sleep(100)
          {:cont, nil}

        bundle ->
          Logger.info("prekey bundle #{canonical} arrived after wait (companion uploaded prekeys)")
          {:halt, bundle}
      end
    end)
  end

  defp canonical_device_jid(jid) do
    if WA.Core.JID.lid?(jid) do
      [user_part | _] = String.split(jid, "@", parts: 2)

      {lid_user, idx} =
        case String.split(user_part, ":", parts: 2) do
          [lid, i] -> {lid, i}
          [lid] -> {lid, "0"}
        end

      case Accounts.get_account_by_lid(lid_user) do
        nil ->
          jid

        account ->
          case Integer.parse(idx) do
            {n, _} -> Accounts.device_jid(account.phone, n)
            :error -> jid
          end
      end
    else
      jid
    end
  end
end
