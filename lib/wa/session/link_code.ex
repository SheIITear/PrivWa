defmodule WA.Session.LinkCode do
  @moduledoc """
  Link-code companion pairing and device-management IQs (`xmlns="md"`):
  companion_hello / primary_hello / companion_finish / refresh_code,
  pair-device, key-index-list and remove-companion-device.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Devices
  alias WA.Core.Store
  alias WA.Features.Pairing

  @server_jid "s.whatsapp.net"

  ## ── Link-code pairing ────────────────────────────────────────────────

  def handle_link_code(state, node, reg, id) do
    stage = attr(reg, "stage")

    case stage do
      "companion_hello" ->
        phone_jid = attr(reg, "jid") || ""

        wrapped =
          Codec.child_content(reg, "link_code_pairing_wrapped_companion_ephemeral_pub") ||
            Codec.child_content(node, "link_code_pairing_wrapped_companion_ephemeral_pub")

        noise_pub =
          Codec.child_content(reg, "companion_server_auth_key_pub") ||
            Codec.child_content(node, "companion_server_auth_key_pub")

        platform =
          text_content(Codec.child(reg, "companion_platform_display")) ||
            text_content(Codec.child(node, "companion_platform_display"))

        platform_id =
          Codec.child_content(reg, "companion_platform_id") ||
            Codec.child_content(node, "companion_platform_id")

        with {:ok, wrapped} <- ok_or(wrapped, :missing_wrapped_ephemeral),
             {:ok, noise_pub} <- ok_or(noise_pub, :missing_noise_pub) do
          phone = phone_part(phone_jid)

          valid_phone_jid? =
            WA.Core.JID.pn?(phone_jid) and
              String.length(phone) >= 6 and String.length(phone) <= 15 and
              WA.Core.Ids.digits?(phone) and not WA.Core.Ids.valid_lid_user?(phone)

          account = Accounts.get_account(phone)
          primary_pid = if valid_phone_jid?, do: primary_session_pid(phone), else: nil
          has_primary_device? = account != nil and Map.has_key?(account.devices || %{}, 0)

          hello_result =
            cond do
              not valid_phone_jid? ->
                {:error, :invalid_phone_jid}

              primary_pid ->
                Pairing.companion_hello_primary(
                  self(),
                  phone_jid,
                  wrapped,
                  noise_pub,
                  platform || ""
                )

              has_primary_device? ->
                # The account has a real primary device, but it is offline:
                # companion linking must be approved by that primary, not by
                # the server's simulated fallback.
                {:error, :primary_offline}

              true ->
                # No primary device exists (simulated/test account): allow the
                # simulated-phone flow (approved via the authenticated panel).
                Pairing.companion_hello(self(), phone_jid, wrapped, noise_pub, platform || "")
            end

          case hello_result do
            {:ok, ref} ->
              Logger.info(
                "Session #{state.conn_id}: companion_hello for #{phone_jid} (ref #{short_ref(ref)}, #{if primary_pid, do: "primary", else: "simulated"})"
              )

              if primary_pid do
                relay_children =
                  [
                    bin_node("link_code_pairing_ref", ref),
                    bin_node("link_code_pairing_wrapped_companion_ephemeral_pub", wrapped),
                    bin_node("companion_server_auth_key_pub", noise_pub)
                  ] ++
                    if(platform_id,
                      do: [bin_node("companion_platform_id", platform_id)],
                      else: []
                    ) ++
                    if(is_binary(platform) and platform != "",
                      do: [Codec.text_node("companion_platform_display", %{}, platform)],
                      else: []
                    )

                notification =
                  link_code_notification("companion_hello", relay_children, %{
                    "should_show_push_notification" =>
                      attr(reg, "should_show_push_notification") || "true"
                  })

                WA.Session.deliver(primary_pid, notification)
              end

              response =
                Codec.node(
                  "iq",
                  %{
                    "type" => "result",
                    "id" => id,
                    "from" => @server_jid,
                    "t" => Integer.to_string(System.system_time(:second)),
                    "xmlns" => "md"
                  },
                  [
                    Codec.node("link_code_companion_reg", %{"stage" => "companion_hello"}, [
                      bin_node("link_code_pairing_ref", ref)
                    ])
                  ]
                )

              {:ok, push_out(%{state | pair_ref: ref}, response)}

            {:error, reason} ->
              Logger.warning(
                "Session #{state.conn_id}: companion_hello rejected: #{inspect(reason)}"
              )

              if reason == :primary_offline do
                {:ok, push_iq_error(state, node, "not-authorized", 401)}
              else
                {:ok, push_iq_error(state, node, "bad-request", 400)}
              end
          end
        else
          {:error, reason} ->
            Logger.error(
              "Session #{state.conn_id}: companion_hello malformed: #{inspect(reason)}"
            )

            {:ok, push_iq_error(state, node, "bad-request", 400)}
        end

      # Sent by a real primary (device 0) in response to a relayed
      # companion_hello: wraps the primary ephemeral with the pairing code.
      "primary_hello" ->
        wrapped_primary =
          Codec.child_content(reg, "link_code_pairing_wrapped_primary_ephemeral_pub")

        primary_identity_pub = Codec.child_content(reg, "primary_identity_pub")
        ref = Codec.child_content(reg, "link_code_pairing_ref")

        with {:ok, wrapped_primary} <- ok_or(wrapped_primary, :missing_wrapped_primary),
             {:ok, primary_identity_pub} <- ok_or(primary_identity_pub, :missing_primary_identity),
             {:ok, ref} <- ok_or(ref, :missing_ref),
             :ok <- authorize_primary_for_ref(state, ref),
             {:ok, info} <- Pairing.primary_hello(ref, wrapped_primary, primary_identity_pub) do
          state = push_iq_result(state, node, [])

          notification =
            link_code_notification("primary_hello", [
              bin_node("link_code_pairing_wrapped_primary_ephemeral_pub", wrapped_primary),
              bin_node("primary_identity_pub", primary_identity_pub),
              bin_node("link_code_pairing_ref", ref)
            ])

          Logger.info(
            "Session #{state.conn_id}: primary_hello relayed to companion for #{short_ref(info.ref)}"
          )

          WA.Session.deliver(info.companion_pid, notification)
          {:ok, state}
        else
          {:error, reason} ->
            Logger.error("Session #{state.conn_id}: primary_hello failed: #{inspect(reason)}")
            {:ok, push_iq_error(state, node, "not-authorized", 401)}
        end

      "companion_finish" ->
        wrapped_bundle = Codec.child_content(reg, "link_code_pairing_wrapped_key_bundle")
        companion_identity = Codec.child_content(reg, "companion_identity_public")
        ref = Codec.child_content(reg, "link_code_pairing_ref")

        with {:ok, wrapped_bundle} <- ok_or(wrapped_bundle, :missing_key_bundle),
             {:ok, companion_identity} <- ok_or(companion_identity, :missing_identity_pub),
             {:ok, ref} <- ok_or(ref, :missing_ref) do
          if state.pair_ref && ref == state.pair_ref do
            case Pairing.entry_mode(ref) do
              :primary ->
                # Forward the finish to the primary; pair-success is pushed
                # by this session later when the primary uploads <pair-device>.
                case Pairing.forward_companion_finish(ref, wrapped_bundle, companion_identity) do
                  {:ok, info} ->
                    state = push_iq_result(state, node, [])

                    case primary_session_pid(info.phone) do
                      nil ->
                        Logger.warning(
                          "Session #{state.conn_id}: primary session vanished before companion_finish relay"
                        )

                      primary_pid ->
                        notification =
                          link_code_notification("companion_finish", [
                            bin_node("link_code_pairing_wrapped_key_bundle", wrapped_bundle),
                            bin_node("companion_identity_public", companion_identity),
                            bin_node("link_code_pairing_ref", ref)
                          ])

                        WA.Session.deliver(primary_pid, notification)
                    end

                    {:ok, state}

                  {:error, reason} ->
                    Logger.error(
                      "Session #{state.conn_id}: companion_finish relay failed: #{inspect(reason)}"
                    )

                    {:ok, push_iq_error(state, node, "not-authorized", 401)}
                end

              _simulated ->
                case Pairing.companion_finish(self(), ref, wrapped_bundle, companion_identity) do
                  {:ok, %{device: device, device_identity: container}} ->
                    # 1) result the companion_finish IQ.
                    state = push_iq_result(state, node, [])
                    # 2) push pair-success.
                    ps_id = "ps-" <> random_suffix()
                    pair_success = pair_success_node(ps_id, device, container)

                    Logger.info(
                      "Session #{state.conn_id}: pair-success issued for #{device["jid"]}"
                    )

                    state =
                      push_out(
                        %{state | pending_pair_success_id: ps_id, pair_device_jid: device["jid"]},
                        pair_success
                      )

                    # Device-management: tell the account's other devices
                    # (account_sync) and every other account's devices (devices).
                    Devices.notify_added(device)

                    {:ok, state}

                  {:error, reason} ->
                    Logger.error(
                      "Session #{state.conn_id}: companion_finish failed: #{inspect(reason)}"
                    )

                    {:ok, push_iq_error(state, node, "not-authorized", 401)}
                end
            end
          else
            Logger.error("Session #{state.conn_id}: companion_finish ref mismatch")
            {:ok, push_iq_error(state, node, "not-authorized", 401)}
          end
        else
          {:error, reason} ->
            Logger.error(
              "Session #{state.conn_id}: companion_finish malformed: #{inspect(reason)}"
            )

            {:ok, push_iq_error(state, node, "bad-request", 400)}
        end

      "refresh_code" ->
        ref =
          Codec.child_content(reg, "link_code_pairing_ref") ||
            Codec.child_content(node, "link_code_pairing_ref")

        Logger.info("Session #{state.conn_id}: refresh_code for ref #{short_ref(ref || "")}")

        state =
          case ref && Pairing.companion_session(ref) do
            {:ok, companion_pid} when is_pid(companion_pid) ->
              notif =
                link_code_notification(
                  "refresh_code",
                  [bin_node("link_code_pairing_ref", ref)],
                  %{"force_manual_refresh" => "false"}
                )

              WA.Session.deliver(companion_pid, notif)
              state

            _ ->
              state
          end

        {:ok, push_iq_result(state, node, [])}

      _ ->
        Logger.warning("Session #{state.conn_id}: unknown link_code stage #{stage}")
        {:ok, push_iq_result(state, node, [])}
    end
  end

  # The connected primary (device 0) session for a phone, if any.
  defp primary_session_pid(phone) when is_binary(phone) do
    phone = phone_part(phone)

    case Registry.lookup(WA.SessionRegistry, {:jid, Accounts.phone_jid(phone)}) do
      [{pid, _} | _] -> pid
      [] -> nil
    end
  end

  defp link_code_notification(stage, children, reg_attrs \\ %{}) do
    Codec.node(
      "notification",
      %{
        "id" => "lc-" <> random_suffix(),
        "type" => "link_code_companion_reg",
        "from" => @server_jid,
        "t" => Integer.to_string(System.system_time(:second))
      },
      [Codec.node("link_code_companion_reg", Map.put(reg_attrs, "stage", stage), children)]
    )
  end

  # Primary uploads <pair-device> after finishing the link-code handshake:
  #   <iq type=set xmlns=md><pair-device>
  #     <ref>…</ref><pub-key>companion noise pub</pub-key>
  #     <device-identity>ADVSignedDeviceIdentityHMAC</device-identity>
  #     <key-index-list ts=…>…</key-index-list>
  #   </pair-device></iq>
  def handle_pair_device(state, node, child) do
    ref = text_content(Codec.child(child, "ref"))
    pub_key = Codec.child_content(child, "pub-key")
    container = Codec.child_content(child, "device-identity")

    with {:ok, ref} <- ok_or(ref, :missing_ref),
         :ok <- authorize_primary_for_ref(state, ref),
         {:ok, container} <- ok_or(container, :missing_device_identity),
         {:ok, info} <- Pairing.complete_primary_pairing(ref, container, pub_key || <<>>, nil) do
      device = info.device

      response =
        push_iq_result(state, node, [
          Codec.node("device", %{"jid" => device["jid"], "lid" => device["lid"]})
        ])

      store_key_index_list(info.phone, Codec.child(child, "key-index-list"))
      send(info.companion_pid, {:primary_pair_success, device, container})
      Logger.info("Session #{state.conn_id}: pair-device from primary created #{device["jid"]}")
      {:ok, response}
    else
      {:error, reason} ->
        Logger.error("Session #{state.conn_id}: pair-device failed: #{inspect(reason)}")
        {:ok, push_iq_error(state, node, "not-authorized", 401)}
    end
  end

  def store_key_index_list(phone, %{} = node) when is_binary(phone) do
    bytes =
      case node do
        %{"content_b64" => b64} when is_binary(b64) ->
          case Base.decode64(b64) do
            {:ok, bin} -> bin
            :error -> nil
          end

        %{"content" => c} when is_binary(c) ->
          c

        _ ->
          nil
      end

    if is_binary(bytes) and bytes != "" do
      Store.put(:config, "key_index_list:" <> phone, %{
        "ts" => attr(node, "ts") || Integer.to_string(System.system_time(:second)),
        "bytes" => Base.encode64(bytes)
      })
    end

    :ok
  end

  def store_key_index_list(_phone, _node), do: :ok

  # Primary unlinks a companion (or all companions) via remove-companion-device.
  # Only device 0 of the owning account may unlink companions (or unlink all);
  # a companion may only unlink itself. Any other target is rejected.
  def handle_remove_companion_device(state, node, child) do
    phone = state.phone || (state.jid && phone_part(state.jid))
    primary? = is_binary(phone) and state.jid == phone <> "@s.whatsapp.net"

    Logger.info(
      "Session #{state.conn_id}: remove-companion-device attrs=#{inspect(child["attrs"])} state_jid=#{inspect(state.jid)}"
    )

    cond do
      attr(child, "all") == "true" ->
        if primary? and phone do
          case Accounts.get_account(phone) do
            nil ->
              :ok

            account ->
              account.devices
              |> Enum.filter(fn {idx, _d} -> idx != 0 end)
              |> Enum.each(fn {_idx, d} -> Devices.remove(d["jid"]) end)
          end

          {:ok, push_iq_result(state, node, [])}
        else
          Logger.warning(
            "Session #{state.conn_id}: unauthorized remove-companion-device all=true"
          )

          {:ok, push_iq_error(state, node, "not-authorized", 401)}
        end

      is_binary(attr(child, "jid")) ->
        target_jid = attr(child, "jid")

        # Clients may pass either the phone JID (358...:N@s.whatsapp.net) or the
        # LID JID (772...:N@lid); Store keys by canonical phone JID.
        target =
          Store.get(:devices, target_jid) ||
            Enum.find_value(Store.all(:devices), fn {_k, d} ->
              if is_map(d) and d["lid"] == target_jid, do: d, else: nil
            end)

        allowed? =
          is_map(target) and target["index"] != 0 and
            ((is_binary(phone) and target["phone"] == phone and
                (primary? or target["jid"] == state.jid or target["lid"] == state[:lid])) or
               (is_binary(state.pair_device_jid) and target["jid"] == state.pair_device_jid))

        if allowed? do
          case Devices.remove(target["jid"]) do
            {:ok, _device} -> {:ok, push_iq_result(state, node, [])}
            {:error, _reason} -> {:ok, push_iq_result(state, node, [])}
          end
        else
          Logger.warning(
            "Session #{state.conn_id}: unauthorized remove-companion-device target=#{inspect(target_jid)}"
          )

          {:ok, push_iq_error(state, node, "not-authorized", 401)}
        end

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  # Only a logged-in device 0 of the pairing's account may drive the
  # primary side of link-code pairing (primary_hello / pair-device). The
  # companion knows the ref, so without this check it could approve itself.
  defp authorize_primary_for_ref(state, ref) do
    case Pairing.entry_phone(ref) do
      {:ok, phone} when is_binary(phone) ->
        if state.jid == phone <> "@s.whatsapp.net", do: :ok, else: {:error, :not_primary_device}

      _ ->
        {:error, :unknown_ref}
    end
  end

  def pair_success_node(id, device, container) do
    Codec.node(
      "iq",
      %{
        "id" => id,
        "type" => "set",
        "xmlns" => "md",
        "from" => @server_jid,
        "t" => Integer.to_string(System.system_time(:second))
      },
      [
        Codec.node("pair-success", %{}, [
          Codec.node("jurisdiction", %{"iso" => "US", "cc" => "1"}),
          Codec.node("device", %{"jid" => device["jid"], "lid" => device["lid"]}),
          bin_node("device-identity", container),
          Codec.node("platform", %{"name" => primary_platform(device["phone"])}),
          Codec.node("biz", %{"name" => ""})
        ])
      ]
    )
  end

  # Platform name of the account's primary (device 0) phone.
  defp primary_platform(phone) when is_binary(phone) do
    case Accounts.get_account(phone) do
      %{devices: devices} ->
        case Map.get(devices, 0) do
          %{"platform" => p} when is_binary(p) and p != "" -> p
          _ -> "android"
        end

      _ ->
        "android"
    end
  end

  defp primary_platform(_), do: "android"
end
