defmodule PrivWaWeb.MobileRegistrationController do

  use PrivWaWeb, :controller
  require Logger

  def exist(conn, _params), do: handle(conn, &WA.Features.MobileRegistration.exist/1, ios_exist_fallback())
  def code(conn, _params) do
    fallback = fn ->
      if phone = System.get_env("WA_MOBILE_FALLBACK_PHONE") do
        {:ok, _code} = WA.Features.MobileRegistration.create_pending_code(phone)
      end

      %{"status" => "sent", "sms_wait" => 0}
    end

    handle_with_fallback(conn, &WA.Features.MobileRegistration.request_code/1, fallback)
  end
  def register(conn, _params) do
    ua = conn |> get_req_header("user-agent") |> List.first() || ""
    handle_with_fallback(conn, &WA.Features.MobileRegistration.register/1, fn -> register_fallback(ua) end)
  end
  def challenge(conn, _params), do: handle(conn, &WA.Features.MobileRegistration.unsupported/1)
  def security(conn, _params), do: handle(conn, &WA.Features.MobileRegistration.unsupported/1)
  def consent(conn, _params), do: handle(conn, &WA.Features.MobileRegistration.unsupported/1)

  def exist_ios(conn, _params), do: json(conn, ios_exist_fallback())

  # POST /v2/passkey_auth — passkey login probe (iOS 26.49 login flow).
  # iOS tries passkey login before falling back to the SMS/OTP /v2/exist flow.
  # Answer "disabled" so the app drops passkey and continues with /v2/exist.
  def passkey_auth(conn, _params) do
    conn =
      case read_raw_body(conn) do
        {:ok, body, conn2} ->
          case WA.Features.MobileRegistration.decrypt_body(body) do
            {:ok, fields} ->
              Logger.info("passkey_auth: ENC DECRYPTED OK fields=#{inspect(fields)}")

            {:error, reason} ->
              Logger.warning(
                "passkey_auth: ENC decrypt FAILED #{inspect(reason)} body=#{inspect(binary_part(body, 0, min(byte_size(body), 80)))}"
              )
          end

          conn2

        _ ->
          conn
      end

    json(conn, %{"status" => "fail", "reason" => "disabled"})
  end

  # GET /v2/invite_preview — pre-registration invite check (no invite pending).
  def invite_preview(conn, _params), do: json(conn, %{"status" => "fail", "reason" => "incorrect"})

  @ios_ab_hash "4LXzdP"
  @ios_ab_key "it8,amA,5Bi,ER,CU,Hx,VD"

  defp ios_abprop_response do
    phone = ios_phone()
    exp_cfg = System.get_env("WA_IOS_ABPROP_EXPCFG") || "[]"

    account = WA.Core.Accounts.ensure_account(phone)
    lid_user = Integer.to_string(account.lid_user)

    %{
      "ab_hash" => @ios_ab_hash,
      "ab_key" => @ios_ab_key,
      "exp_cfg" => exp_cfg,
      "login" => phone,
      "lid" => lid_user,
      "lid_jid" => lid_user,
      "lid_user" => lid_user,
      "type" => "new",
      "status" => "ok"
    }
  end

  defp ios_phone do
    System.get_env("WA_IOS_FALLBACK_PHONE") ||
      System.get_env("WA_MOBILE_FALLBACK_PHONE") ||
      Application.get_env(:privwa, :ios_fallback_phone) ||
      "15551234567"
  end

  defp ios_exist_fallback do
    case System.get_env("WA_IOS_EXIST_STATUS") || "ok" do
      "incorrect" -> %{"status" => "fail", "reason" => "incorrect"}
      _ -> ios_abprop_response()
    end
  end

  # Telemetry/log uploads: accept and discard.
  def client_log(conn, _params) do
    Logger.debug("iOS client_log upload: #{inspect(conn.query_string)}")
    json(conn, %{"status" => "ok"})
  end

  # GET /v2/reg_onboard_abprop?ENC=...: onboarding AB props (real-shaped).
  def abprop(conn, _params), do: json(conn, ios_abprop_response())

  def status_php(conn, _params) do
    json(conn, %{
      "version" => %{"available" => "true"},
      "email" => %{"available" => "true"}
    })
  end

  # POST /falco/pigeon_nest — FFLogger analytics upload; accept and discard.
  def pigeon_nest(conn, _params) do
    conn |> put_status(:ok) |> text("ok")
  end

  def fls_upload_check(conn, _params) do
    conn |> put_status(:forbidden) |> text("no_upload")
  end

  def network_resource(conn, _params), do: json(conn, %{})
  def downloadable(conn, _params), do: json(conn, %{})

  def prewarm(conn, _params), do: json(conn, %{"status" => "ok"})
  def graphql(conn, _params), do: json(conn, %{"data" => %{}})

  defp register_fallback(ua) do
    phone = ios_phone()
    account = WA.Core.Accounts.ensure_account(phone)

    login =
      if String.contains?(ua, "Android"),
        do: phone <> "@s.whatsapp.net",
        else: phone

    %{
      "status" => "ok",
      "login" => login,
      "lid" => WA.Core.Accounts.lid_jid(account.lid_user, 0)
    }
  end

  defp handle(conn, fun, fallback \\ nil) do
    handle_with_fallback(conn, fun, fallback)
  end

  defp handle_with_fallback(conn, fun, fallback) do
    with {:ok, body, conn} <- read_raw_body(conn),
         {:ok, response} <- fun.(body) do
      json(conn, response)
    else
      {:error, :invalid_registration_request} ->
        if fallback do
          fb = if is_function(fallback, 0), do: fallback.(), else: fallback
          Logger.info("Registration body not decryptable (iOS ENC key mismatch); answering fallback #{inspect(fb)}")
          json(conn, fb)
        else
          conn |> put_status(:bad_request) |> json(%{"status" => "fail", "reason" => "invalid_request"})
        end

      {:error, reason} ->
        if fallback do
          fb = if is_function(fallback, 0), do: fallback.(), else: fallback
          Logger.info("Registration handler error #{inspect(reason)}; answering fallback #{inspect(fb)}")
          json(conn, fb)
        else
          conn |> put_status(:bad_request) |> json(%{"status" => "fail", "reason" => to_string(reason)})
        end
    end
  end

  defp read_raw_body(conn, acc \\ "") do
    case Plug.Conn.read_body(conn, length: 128 * 1024) do
      {:ok, body, conn} -> {:ok, acc <> body, conn}
      {:more, body, conn} when byte_size(acc) + byte_size(body) <= 256 * 1024 -> read_raw_body(conn, acc <> body)
      {:more, _body, _conn} -> {:error, :body_too_large}
      {:error, _reason} -> {:error, :invalid_registration_request}
    end
  end
end
