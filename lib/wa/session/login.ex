defmodule WA.Session.Login do
  @moduledoc """
  ClientPayload handling: device login (including lazy device-0 creation for
  new primary numbers), Noise/identity verification and post-login provisioning.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Telemetry
  alias WA.Session.Routing.Delivery
  alias WA.Session.Presence
  @server_jid "s.whatsapp.net"
  @keepalive_ms 30_000

  def handle_client_payload(state, client_payload_bytes) do
    case Codec.decode_proto("ClientPayload", client_payload_bytes) do
      {:ok, %{"fields" => fields}} ->
        state = %{state | client_payload: fields}

        cond do
          has_field?(fields, "username") ->
            handle_login(state, fields)

          has_field?(fields, "devicePairingData") ->
            Logger.info("Session #{state.conn_id}: registration payload; waiting for pairing code request")
            {:ok, state}

          true ->
            Logger.warning("Session #{state.conn_id}: ClientPayload without username/registration")
            {:ok, state}
        end

      {:error, reason} ->
        Logger.error("Session #{state.conn_id}: ClientPayload decode failed: #{inspect(reason)}")
        {:stop, state}
    end
  end

  defp payload_push_name(fields) do
    case fields["pushName"] do
      %{"value" => b64} when is_binary(b64) ->
        case Base.decode64(b64) do
          {:ok, name} when byte_size(name) > 0 ->
            if String.valid?(name), do: name, else: nil

          _ ->
            nil
        end

      _ ->
        nil
    end
  end

  defp handle_login(state, fields) do
    username = varint_value(fields["username"])
    device_index = varint_value(fields["device"]) || 0

    login_result =
      case Accounts.lookup_login(username, device_index) do
        {:error, :unknown_device} when device_index == 0 ->
          # Mobile primary (device 0) login: lazily create the account/device
          # record only for a number that has no account at all. Never turn a
          # LID-shaped id into a phone account, and never create a primary for
          # an existing account (e.g. a companion-only account or an existing
          # number owned by another primary).
          phone = Integer.to_string(username)

          valid_phone? =
            String.length(phone) >= 6 and String.length(phone) <= 15 and
              WA.Core.Ids.digits?(phone) and not WA.Core.Ids.valid_lid_user?(phone)

          if valid_phone? and Accounts.get_account(phone) == nil do
            {:ok, _device} = Accounts.ensure_primary_device(phone, %{platform: "android"})
            Accounts.lookup_login(username, device_index)
          else
            {:error, :unknown_device}
          end

        other ->
          other
      end

    case login_result do
      {:ok, _account, device} ->
        case normalize_verify(verify_login_device(state, device)) do
          {:ok, pending_identity} ->
            kick_replaced_sessions(device["jid"])
            push_name = payload_push_name(fields)
            if is_binary(push_name), do: WA.Session.Privacy.set_push_name(device["phone"], push_name)
            push_name = push_name || WA.Session.Privacy.push_name(device["phone"])

            state = %{
              state
              | jid: device["jid"],
                lid: device["lid"],
                phone: device["phone"],
                push_name: push_name,
                identity_pending: pending_identity
            }

            WA.Session.register_jid(device["jid"])
            WA.Session.register_jid(device["lid"])
            Telemetry.connection_up(device["jid"])
            Process.send_after(self(), :keepalive, @keepalive_ms)
            Presence.mark_presence_available(device["jid"])

            success =
              Codec.node(
                "success",
                %{
                  "jid" => device["jid"],
                  "lid" => device["lid"],
                  "t" => Integer.to_string(System.system_time(:second))
                }
                |> maybe_attr("display_name", push_name)
              )

            Logger.info("Session #{state.conn_id}: login ok for #{device["jid"]}")
            state = push_out(state, success)

            state = WA.Session.Helpers.push_offline_complete(state)

            # Optional LID-PN mapping notification (opt-in via WA_LID_PN_PUSH=1);
            # Android 2.27 clients receive lid in <success> and reject this shape.
            state =
              if System.get_env("WA_LID_PN_PUSH") == "1" and is_binary(device["lid"]) and device["lid"] != "" do
                mapping =
                  Codec.node(
                    "notification",
                    %{
                      "id" => "lid-" <> random_suffix(),
                      "type" => "lid-pn-mapping",
                      "from" => @server_jid,
                      "to" => device["jid"],
                      "t" => Integer.to_string(System.system_time(:second))
                    },
                    [
                      Codec.node("mapping", %{
                        "pn" => device["jid"],
                        "lid" => device["lid"]
                      })
                    ]
                  )

                push_out(state, mapping)
              else
                state
              end

            if pending_identity do
              Logger.info(
                "Session #{state.conn_id}: awaiting identity verification for legacy device #{device["jid"]}"
              )

              # Prompt the client to upload a fresh prekey bundle: the pending
              # session only accepts encrypt-namespace traffic until the bundle
              # proves the device's stored identity.
              request =
                Codec.node(
                  "notification",
                  %{
                    "id" => "enc-req-" <> random_suffix(),
                    "type" => "encrypt",
                    "from" => @server_jid,
                    "to" => device["jid"],
                    "t" => Integer.to_string(System.system_time(:second))
                  },
                  [Codec.node("count", %{"value" => "0"})]
                )

              {:ok, push_out(state, request)}
            else
              state = WA.Session.Provisioning.provision(state)
              Delivery.drain_queue(state)
            end

          {:error, reason} ->
            Logger.warning(
              "Session #{state.conn_id}: login rejected for #{device["jid"]} (#{inspect(reason)})"
            )

            failure = Codec.node("failure", %{"reason" => "401"})
            {:stop, push_out(state, failure)}
        end

      {:error, :unknown_device} ->
        Logger.warning("Session #{state.conn_id}: login failed for username=#{username} device=#{device_index}")

        failure = Codec.node("failure", %{"reason" => "401"})
        state = push_out(state, failure)
        {:stop, state}
    end
  end

  defp normalize_verify(:ok), do: {:ok, nil}
  defp normalize_verify({:pending_identity, expected}), do: {:ok, expected}
  defp normalize_verify({:error, reason}), do: {:error, reason}
  defp normalize_verify(other), do: {:error, other}

  defp verify_login_device(state, device) do
    case state.noise_client_static do
      static when is_binary(static) and byte_size(static) == 32 ->
        Accounts.verify_device_noise_key(device["jid"], Base.encode64(static))

      _ ->
        {:error, :missing_noise_static_key}
    end
  end

  defp kick_replaced_sessions(device_jid) do
    Registry.lookup(WA.SessionRegistry, {:jid, device_jid})
    |> Enum.map(&elem(&1, 0))
    |> Enum.filter(&(&1 != self()))
    |> Enum.each(&GenServer.cast(&1, :replaced))
  end

end
