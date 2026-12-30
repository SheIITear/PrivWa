defmodule WA.Features.MobileRegistration do

  require Logger
  alias WA.Core.Accounts

  alias WA.Core.Crypto

  alias WA.Core.Store
  @cc_regex Regex.import(~r/^[1-9][0-9]{0,2}$/E)
  @national_regex Regex.import(~r/^[0-9]{1,15}$/E)
  @code_strip_regex Regex.import(~r/[\s-]/E)

  @prefix "mobile_registration:"
  @lock_prefix "mobile_reg_lock:"
  @code_ttl_seconds 300
  @max_attempts_per_code 5
  @max_failures_per_window 20
  @failure_window_seconds 900

  ## ── Endpoint handlers ────────────────────────────────────────────────

  def exist(body) do
    with {:ok, fields} <- decrypt_body(body),
         {:ok, phone} <- phone_from(fields) do
      response =
        case Accounts.get_account(phone) do
          %{devices: devices} when is_map(devices) ->
            case Map.get(devices, 0) do
              %{"identity_pub" => stored} when is_binary(stored) ->
                requested = fields["e_ident"] || ""
                if stored == requested, do: %{"status" => "ok"}, else: %{"status" => "fail", "reason" => "incorrect"}

              _ ->
                %{"status" => "fail", "reason" => "incorrect"}
            end

          _ ->
            %{"status" => "fail", "reason" => "incorrect"}
        end

      {:ok, response}
    else
      {:error, reason} -> {:error, reason}
    end
  end

  def request_code(body) do
    with {:ok, fields} <- decrypt_body(body),
         {:ok, phone} <- phone_from(fields) do
      now = System.system_time(:second)
      key = @prefix <> phone

      # Rate limit: reuse a pending code created in the last 30 seconds instead
      # of letting a caller reset the attempt counter by requesting again.
      case Store.get(:config, key) do
        %{"created_at" => created, "expires_at" => expires_at}
        when is_integer(created) and is_integer(expires_at) and expires_at >= now and
               now - created < 30 ->
          {:ok, %{"status" => "sent", "sms_wait" => 0}}

        _ ->
          code = random_code()
          method = fields["method"] || "sms"

          pending = %{
            "phone" => phone,
            "code" => code,
            "method" => method,
            "fields" => fields,
            "attempts" => 0,
            "created_at" => now,
            "expires_at" => now + @code_ttl_seconds
          }

          :ok = Store.put(:config, key, pending)
          {:ok, %{"status" => "sent", "sms_wait" => 0}}
      end
    else
      {:error, reason} -> {:error, reason}
    end
  end

  def register(body) do
    with {:ok, fields} <- decrypt_body(body),
         {:ok, phone} <- phone_from(fields) do
      now = System.system_time(:second)
      key = @prefix <> phone
      lock_key = @lock_prefix <> phone
      lock = lock_state(lock_key, now)

      if lock["fails"] >= @max_failures_per_window do
        {:ok, %{"status" => "fail", "reason" => "incorrect"}}
      else
        case Store.get(:config, key) do
          %{"code" => expected, "expires_at" => expires_at} = pending
          when is_integer(expires_at) and expires_at >= now ->
            submitted = normalize_code(fields["code"] || "")

            if submitted == expected do
              info = %{
                noise_pub: decode_b64(pending["fields"]["authkey"] || fields["authkey"] || ""),
                identity_pub: decode_b64(pending["fields"]["e_ident"] || fields["e_ident"] || ""),
                platform: platform_name(pending["fields"]["platform"] || fields["platform"])
              }

              case Accounts.register_primary_device(phone, info) do
                {:ok, _device} ->
                  :ok = Store.delete(:config, key)
                  :ok = Store.delete(:config, lock_key)
                  account = Accounts.get_account(phone)

                  resp =
                    if account do
                      %{"status" => "ok", "login" => phone, "lid" => Integer.to_string(account.lid_user)}
                    else
                      %{"status" => "ok", "login" => phone}
                    end

                  {:ok, resp}

                {:error, :number_in_use} ->
                  :ok = Store.delete(:config, key)
                  {:ok, %{"status" => "fail", "reason" => "incorrect"}}

                {:error, _reason} ->
                  {:ok, %{"status" => "fail", "reason" => "incorrect"}}
              end
            else
              attempts = (pending["attempts"] || 0) + 1

              if attempts >= @max_attempts_per_code do
                :ok = Store.delete(:config, key)
              else
                :ok = Store.put(:config, key, Map.put(pending, "attempts", attempts))
              end

              :ok = Store.put(:config, lock_key, Map.put(lock, "fails", lock["fails"] + 1))
              {:ok, %{"status" => "fail", "reason" => "incorrect"}}
            end

          _ ->
            {:ok, %{"status" => "fail", "reason" => "incorrect"}}
        end
      end
    else
      {:error, reason} -> {:error, reason}
    end
  end

  defp lock_state(lock_key, now) do
    case Store.get(:config, lock_key) do
      %{"first" => first, "fails" => fails}
      when is_integer(first) and is_integer(fails) and now - first < @failure_window_seconds ->
        %{"first" => first, "fails" => fails}

      _ ->
        %{"first" => now, "fails" => 0}
    end
  end

  def unsupported(_body), do: {:ok, %{"status" => "fail", "reason" => "unsupported"}}

  def create_pending_code(phone) when is_binary(phone) do
    now = System.system_time(:second)
    code = random_code()

    pending = %{
      "phone" => phone,
      "code" => code,
      "method" => "sms",
      "fields" => %{"platform" => "android"},
      "created_at" => now,
      "expires_at" => now + @code_ttl_seconds
    }

    :ok = Store.put(:config, @prefix <> phone, pending)
    {:ok, code}
  end

  ## ── Inspection (authenticated API / dashboard) ───────────────────────

  def list_pending do
    now = System.system_time(:second)

    Store.all(:config)
    |> Enum.filter(fn {key, _value} -> is_binary(key) and String.starts_with?(key, @prefix) end)
    |> Enum.map(fn {_key, p} ->
      %{
        phone: p["phone"],
        code: p["code"],
        method: p["method"],
        created_at: p["created_at"],
        expires_in: max(0, (p["expires_at"] || now) - now)
      }
    end)
    |> Enum.sort_by(& &1.created_at)
  end

  ## ── Decryption / parsing ─────────────────────────────────────────────

  def decrypt_body(body) when is_binary(body) do
    params = parse_form(body)

    result =
      with enc when is_binary(enc) and enc != "" <- params["ENC"] || params["enc"],
           {:ok, wire} <- decode_b64_result(enc),
           <<client_pub::binary-size(32), payload::binary>> when byte_size(payload) >= 16 <- wire,
           {:ok, plaintext} <- decrypt_envelope(client_pub, payload) do
        {:ok, parse_form(plaintext)}
      else
        _ -> {:error, :invalid_registration_request}
      end

    Logger.info("decrypt_body: size=#{byte_size(body)} keys=#{inspect(Map.keys(params))} result=#{inspect(result)}")
    if params["ENC"] || params["enc"], do: File.write!("/tmp/last_enc_body.txt", body)
    result
  end

  defp decrypt_envelope(client_pub, payload) do
    ct_size = byte_size(payload) - 16
    <<ct::binary-size(^ct_size), tag::binary-size(16)>> = payload
    shared = :crypto.compute_key(:ecdh, client_pub, Crypto.registration_private(), :x25519)

    case :crypto.crypto_one_time_aead(:aes_256_gcm, shared, <<0::96>>, ct, <<>>, tag, false) do
      :error -> {:error, :decrypt_failed}
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
    end
  end

  defp parse_form(binary) do
    binary
    |> String.split("&", trim: true)
    |> Enum.reduce(%{}, fn pair, acc ->
      {raw_k, raw_v} =
        case String.split(pair, "=", parts: 2) do
          [k, v] -> {k, v}
          [k] -> {k, ""}
        end

      k = URI.decode_www_form(raw_k)
      v = URI.decode_www_form(raw_v)
      Map.put(acc, k, v)
    end)
  end

  defp phone_from(fields) do
    cc = fields["cc"] || ""
    national = fields["in"] || ""
    phone = cc <> national

    if Regex.match?(@cc_regex, cc) and Regex.match?(@national_regex, national) and
         String.length(phone) >= 6 and String.length(phone) <= 15 do
      {:ok, phone}
    else
      {:error, :invalid_phone}
    end
  end

  defp random_code do
    code = 100_000 + :rand.uniform(900_000)
    Integer.to_string(code)
  end

  defp normalize_code(code) do
    code |> String.replace(@code_strip_regex, "") |> String.trim()
  end

  defp platform_name("Android"), do: "android"
  defp platform_name("SMBA"), do: "android"
  defp platform_name("iOS"), do: "ios"
  defp platform_name("SMB iOS"), do: "ios"
  defp platform_name(_), do: "android"

  defp decode_b64(str) do
    case decode_b64_result(str) do
      {:ok, bin} -> bin
      _ -> <<>>
    end
  end

  defp decode_b64_result(str) do
    str = String.trim(str)

    # WhatsApp sends unpadded URL-safe base64. Decode url-safe, unpadded FIRST:
    # Base.decode64 (standard alphabet) can otherwise succeed on the wrong bytes.
    attempts = [
      fn -> Base.url_decode64(str, padding: false) end,
      fn -> Base.decode64(str, padding: false) end,
      fn -> Base.url_decode64(str, padding: true) end,
      fn -> Base.decode64(str, padding: true) end
    ]

    Enum.find_value(attempts, {:error, :invalid_base64}, fn fun ->
      case fun.() do
        {:ok, bin} -> {:ok, bin}
        :error -> nil
      end
    end)
  end
end
