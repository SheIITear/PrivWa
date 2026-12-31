defmodule WA.Session.IQ.Extras do
  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Core.Store

  ## ── waffle (xmlns="waffle") ───────────────────────────────────────────

  def handle_waffle_iq(state, node, _child) do
    tags = Codec.children(node) |> Enum.map(& &1["tag"])

    cond do
      "payload_enc_certificates" in tags or "password_pem" in tags ->
        # GetCertificate: real certificate material is not available here.
        {:ok, push_iq_error(state, node, "feature-not-implemented", 501)}

      "encryption_metadata" in tags ->
        # Ping / generate / refresh access tokens / encrypted payload: answer
        # with the ping interval plus an empty encryption_metadata envelope.
        {:ok,
         push_iq_result(state, node, [
           Codec.text_node("ping_interval", %{}, "300"),
           Codec.node("encryption_metadata", %{"version" => "1", "algorithm" => "rsa2048"}, [
             Codec.bin_node("encrypted_key", %{}, <<>>),
             Codec.bin_node("nonce", %{}, <<>>),
             Codec.bin_node("encrypted_data", %{}, <<>>),
             Codec.bin_node("auth_tag", %{}, <<>>)
           ])
         ])}

      true ->
        # StateExists / ForceSuspend / ForceDelete: no waffle state exists.
        {:ok,
         push_iq_result(state, node, [
           Codec.text_node("wf_state", %{}, "0"),
           Codec.text_node("npr", %{}, "false")
         ])}
    end
  end

  ## ── w:biz:msg_feedback ────────────────────────────────────────────────

  def handle_msg_feedback_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "msg_feedback:" <> phone
    stored = Store.get(:config, key) || []

    entry = %{
      "jid" => attr(child, "jid") || "",
      "action" => attr(child, "action") || "",
      "feedback" => attr(child, "feedback") || "",
      "ts" => System.system_time(:second)
    }

    updated = [entry | Enum.reject(stored, &(&1["jid"] == entry["jid"]))] |> Enum.take(200)
    :ok = Store.put(:config, key, updated)
    {:ok, push_iq_result(state, node, [])}
  end

  def handle_comms_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "comms_events:" <> phone
    stored = Store.get(:config, key) || []

    entry = %{
      "promotion_id" => attr(child, "promotion_id") || "",
      "type" => attr(child, "type") || "",
      "timestamp_sec" => attr(child, "timestamp_sec") || "",
      "logdata" => attr(child, "logdata") || "",
      "ts" => System.system_time(:second)
    }

    :ok = Store.put(:config, key, Enum.take([entry | stored], 100))
    {:ok, push_iq_result(state, node, [])}
  end

  ## ── w:stats (WAM telemetry uploads) ───────────────────────────────────

  def handle_stats_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")

    if child["tag"] == "add" do
      key = "wam_stats:" <> phone
      stored = Store.get(:config, key) || []

      entry = %{
        "t" => attr(child, "t") || "",
        "payload" => Base.encode64(text_content(child) || <<>>),
        "received_at" => System.system_time(:second)
      }

      :ok = Store.put(:config, key, Enum.take([entry | stored], 200))
    end

    {:ok, push_iq_result(state, node, [])}
  end

  ## ── w:pay (Brazil PIX payments) ───────────────────────────────────────

  @pix_banks [
    %{
      "bank_name" => "privwa bank 1",
      "image_url" => "",
      "bank_ref_id" => "privwa_bank_1",
      "psp_routing" => "0",
      "ttl" => "3600",
      "is_available" => "true"
    },
    %{
      "bank_name" => "privwa bank 2",
      "image_url" => "",
      "bank_ref_id" => "privwa_bank_2",
      "psp_routing" => "0",
      "ttl" => "3600",
      "is_available" => "true"
    }
  ]

  def handle_pay_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "pay_methods:" <> phone
    methods = Store.get(:config, key) || []
    action = attr(child, "action") || ""
    type = attr(node, "type") || "get"

    cond do
      action == "get-pix-bank-list" or (type == "get" and child["tag"] == "account") ->
        banks = Enum.map(@pix_banks, fn b -> Codec.node("bank", b) end)
        account = Codec.node("account", %{}, [Codec.node("banks", %{}, banks)])
        {:ok, push_iq_result(state, node, [account])}

      action == "create-custom-payment-method" ->
        req = Codec.child(child, "custom_payment_method") || %{}
        method_type = attr(req, "type") || "pix_key"
        credential = "cred-" <> random_suffix()
        created = Integer.to_string(System.system_time(:second))
        country = attr(child, "country") || "BR"

        method = %{
          "type" => method_type,
          "country" => country,
          "created" => created,
          "credential_id" => credential
        }

        :ok = Store.put(:config, key, methods ++ [method])

        node_out =
          Codec.node("custom_payment_method", %{
            "type" => method_type,
            "country" => country,
            "created" => created,
            "credential-id" => credential,
            "p2p-eligible" => "1",
            "p2m-eligible" => "1"
          })

        {:ok, push_iq_result(state, node, [Codec.node("account", %{}, [node_out])])}

      action == "remove-custom-payment-method" ->
        credential = attr(child, "credential_id") || ""
        remaining = Enum.reject(methods, &(&1["credential_id"] == credential))
        :ok = Store.put(:config, key, remaining)
        {:ok, push_iq_result(state, node, [Codec.node("account", %{"version" => "1"})])}

      true ->
        {:ok, push_iq_result(state, node, [Codec.node("account", %{"version" => "1"})])}
    end
  end

  def handle_dirty_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "set"

    if type == "set" and child["tag"] == "clean" do
      key = "dirty_clean:" <> phone
      stored = Store.get(:config, key) || %{}

      updated =
        Map.put(
          stored,
          attr(child, "type") || "account_sync",
          parse_int(attr(child, "timestamp"), System.system_time(:second))
        )

      :ok = Store.put(:config, key, updated)
      {:ok, push_iq_result(state, node, [])}
    else
      phone
      |> dirty_nodes()
      |> then(fn nodes -> {:ok, push_iq_result(state, node, nodes)} end)
    end
  end

  defp dirty_nodes(phone) do
    case Store.get(:config, "dirty_clean:" <> phone) do
      nil ->
        []

      map ->
        Enum.map(map, fn {type, ts} ->
          Codec.node("dirty", %{"type" => type, "timestamp" => Integer.to_string(ts)})
        end)
    end
  end

  ## ── PSA chat blocking (xmlns="w:comms:chat") ─────────────────────────

  def handle_psa_chat_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "psa_chat_block:" <> phone
    type = attr(node, "type") || "get"

    status =
      if type == "set" and child["tag"] == "blocking" do
        action = attr(child, "action") || ""
        value = if action in ["block", "blocked", "on"], do: "blocked", else: "unblocked"
        :ok = Store.put(:config, key, value)
        value
      else
        Store.get(:config, key) || "unblocked"
      end

    {:ok, push_iq_result(state, node, [Codec.node("blocking", %{"status" => status})])}
  end

  ## ── Broadcast-list cap evidence (xmlns="w:b") ────────────────────────

  def handle_cap_evidence_iq(state, node, _child) do
    now = Integer.to_string(System.system_time(:second))

    {:ok,
     push_iq_result(state, node, [
       Codec.node("cap_evidence", %{"state" => "not_capped", "assessed_at" => now})
     ])}
  end

  ## ── Spam / abuse reports (xmlns="spam") ──────────────────────────────

  def handle_spam_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    report_id = "report-" <> random_suffix()
    key = "spam_reports:" <> phone
    stored = Store.get(:config, key) || []

    entry = %{
      "id" => report_id,
      "tag" => child["tag"] || "spam_list",
      "attrs" => child["attrs"] || %{},
      "ts" => System.system_time(:second)
    }

    :ok = Store.put(:config, key, Enum.take([entry | stored], 100))

    {:ok,
     push_iq_result(state, node, [
       Codec.node("report", %{"id" => report_id})
     ])}
  end

  ## ── Private stats credential signing (xmlns="privatestats") ─────────

  def handle_privatestats_iq(state, node, child) do
    t = Integer.to_string(System.system_time(:second))
    scalar = privatestats_scalar()

    sign_el =
      Codec.child(node, "sign_credential") ||
        (child && child["tag"] == "sign_credential" && child) || child

    blinded = sign_el && Codec.child_content(sign_el, "blinded_credential")

    # Blind structure from WA Web (WAWamPrivateStatsToken):
    #   blinded = hashToPoint(token) + [t]B
    #   client unblinds: signed - [t]·acs_public_key
    # So with server scalar s: signed = s·blinded, acs_public_key = s·B gives
    # unblinded = s·hashToPoint(token) — a real, unblindable signature.
    signed =
      with true <- is_binary(blinded) and byte_size(blinded) == 32,
           {:ok, s} <- Codec.ed25519_scalar_mult(blinded, scalar) do
        s
      else
        _ -> :crypto.strong_rand_bytes(32)
      end

    acs =
      case Codec.ed25519_base_scalar(scalar) do
        {:ok, k} -> k
        _ -> :crypto.strong_rand_bytes(32)
      end

    sign =
      Codec.node("sign_credential", %{"t" => t}, [
        Codec.bin_node("signed_credential", %{}, signed),
        Codec.bin_node("acs_public_key", %{}, acs)
      ])

    {:ok, push_iq_result(state, node, [sign])}
  end

  defp privatestats_scalar do
    case Store.get(:config, "privatestats_scalar") do
      s when is_binary(s) and byte_size(s) == 32 ->
        s

      _ ->
        s = :crypto.strong_rand_bytes(32)
        :ok = Store.put(:config, "privatestats_scalar", s)
        s
    end
  end

  ## ── Account-level IQs (xmlns="urn:xmpp:whatsapp:account") ────────────

  def handle_account_iq(state, node, child) do
    case child["tag"] do
      "gdpr" ->
        {:ok, push_iq_result(state, node, [Codec.node("gdpr", %{"status" => "ok"})])}

      "accept_pay" ->
        {:ok, push_iq_result(state, node, [Codec.node("accept_pay")])}

      "crypto" ->
        handle_backup_crypto_iq(state, node, child)

      _ ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  defp handle_backup_crypto_iq(state, node, child) do
    action = get_in(child, ["attrs", "action"])
    phone = state.phone || phone_part(state.jid || "")
    key = "backup_crypto:" <> phone

    {code, password} =
      case Store.get(:config, key) do
        %{"code" => c, "password" => p} ->
          {c, p}

        _ ->
          c = :crypto.strong_rand_bytes(32)
          p = :crypto.strong_rand_bytes(16)
          :ok = Store.put(:config, key, %{"code" => c, "password" => p})
          {c, p}
      end

    result =
      case action do
        "get" ->
          Codec.node("crypto", %{"version" => "1"}, [
            Codec.bin_node("password", %{}, password)
          ])

        _ ->
          Codec.node("crypto", %{"version" => "1"}, [
            Codec.bin_node("code", %{}, code),
            Codec.bin_node("password", %{}, password)
          ])
      end

    {:ok, push_iq_result(state, node, [result])}
  end
end
