defmodule PrivWaWeb.APIController do
  @moduledoc """
  Observability + automation JSON API.

  * `GET /api/traffic/recent` – Noise-decoded stanza ring buffer (optionally
    filtered by JID)
  * `GET /api/stats` – metrics summary, connected JIDs, local Noise CA info
  * `GET /api/pairings` – pending link-code pairing requests
  * `POST /api/pairings/:ref/approve` – simulated-phone approval; body must
    carry the 8-character `code` the companion generated
  * `GET /api/accounts` / `GET /api/devices` / `GET /api/queues/:jid`
  """

  use PrivWaWeb, :controller

  @doc "Public: Noise CA root public key + fallback flag (no user/server state)."
  def noise(conn, _params) do
    {tcp_host, tcp_port} = public_endpoint()
    crypto = WA.Core.Crypto.ensure!()

    json(conn, %{
      ca_root_public: Base.encode16(crypto.root.public, case: :lower),
      registration_public: Base.encode16(crypto.registration.public, case: :lower),
      registration_base_url: mobile_registration_base_url(),
      mobile_tcp_host: tcp_host,
      mobile_tcp_port: tcp_port,
      public_host: public_host(),
      force_fallback: Application.get_env(:privwa, :noise_force_fallback, false),
      cert_chain: Base.encode64(crypto.cert_chain)
    })
  end

  # Companion identity public keys of simulated accounts (accounts linked via
  # Web UI code approval with no primary phone / device 0). The WA Web connector
  # shim uses this to finish local critical bootstrap on simulated accounts only.
  def simulated_accounts(conn, _params) do
    all_devices =
      WA.Core.Store.all(:devices) |> Enum.map(fn {_k, d} -> d end) |> Enum.filter(&is_map/1)

    phones_with_primary =
      all_devices
      |> Enum.filter(fn d -> d["index"] == 0 end)
      |> Enum.map(fn d -> d["phone"] end)
      |> MapSet.new()

    pubs =
      all_devices
      |> Enum.filter(fn d ->
        ip = d["identity_pub"]

        d["index"] != 0 and not MapSet.member?(phones_with_primary, d["phone"]) and
          is_binary(ip) and byte_size(ip) > 0
      end)
      |> Enum.map(fn d ->
        ip = d["identity_pub"]
        if byte_size(ip) == 32, do: Base.encode64(ip), else: ip
      end)
      |> Enum.uniq()

    json(conn, %{identity_pubs: pubs})
  end

  defp public_host do
    case Application.get_env(:privwa, :tunnel_host) || Application.get_env(:privwa, :public_host) do
      host when is_binary(host) and host != "" -> host
      _ -> nil
    end
  end

  defp public_endpoint do
    case public_host() do
      nil ->
        {"127.0.0.1", Application.get_env(:privwa, :mobile_port, 5222)}

      host_port ->
        {host, port} = split_host_port(host_port)
        {host, port}
    end
  end

  defp split_host_port(host_port) do
    case String.split(String.trim(host_port), ":", parts: 2) do
      [host, port] ->
        case Integer.parse(port) do
          {n, _} -> {host, n}
          :error -> {host, default_public_port()}
        end

      [host] ->
        {host, default_public_port()}
    end
  end

  defp default_public_port do
    if WA.Features.Media.scheme() == "https", do: 443, else: 80
  end

  defp mobile_registration_base_url do
    case System.get_env("WA_REGISTRATION_BASE_URL") do
      url when is_binary(url) and url != "" ->
        url

      _ ->
        case public_host() do
          nil ->
            "http://127.0.0.1:" <>
              Integer.to_string(Application.get_env(:privwa, :http_port, 4000)) <> "/v2"

          host_port ->
            scheme = System.get_env("WA_REGISTRATION_SCHEME") || "http"
            scheme <> "://" <> host_port <> "/v2"
        end
    end
  end

  def stats(conn, _params) do
    summary = WA.Core.Telemetry.summary()
    crypto = WA.Core.Crypto.ensure!()

    json(conn, %{
      summary: summary,
      connected_jids: WA.Core.Telemetry.connected_jids(),
      noise: %{
        ca_root_public: Base.encode16(crypto.root.public, case: :lower),
        registration_public: Base.encode16(crypto.registration.public, case: :lower),
        force_fallback: Application.get_env(:privwa, :noise_force_fallback, false)
      }
    })
  end

  def traffic(conn, params) do
    limit = int_param(params, "limit", 50)
    jid = params["jid"]

    entries =
      WA.Core.Telemetry.recent(limit, jid)
      |> Enum.map(fn entry ->
        %{
          seq: entry[:seq],
          timestamp: entry[:timestamp],
          dir: entry[:dir],
          direction: entry[:dir],
          jid: entry[:jid],
          tag: entry[:tag],
          type: entry[:type],
          bytes: entry[:bytes],
          codec_us: entry[:codec_us],
          node: entry[:node],
          decoded_node: entry[:node]
        }
      end)

    json(conn, %{entries: entries})
  end

  def pairings(conn, _params) do
    json(conn, %{pending: WA.Features.Pairing.list_pending()})
  end

  ## ── Webhook config ────────────────────────────────────────────────────

  def webhook_get(conn, _params) do
    json(conn, %{url: WA.Features.Webhook.url()})
  end

  def webhook_set(conn, params) do
    url = to_string(params["url"] || "")
    :ok = WA.Features.Webhook.set_url(url)
    json(conn, %{ok: true, url: WA.Features.Webhook.url()})
  end

  # Spec alias: GET /api/pairing/codes — active pending pairing codes.
  def pairing_codes(conn, _params) do
    pending =
      WA.Features.Pairing.list_pending()
      |> Enum.map(fn p ->
        %{
          jid: p.phone_jid,
          phone: p.phone,
          ref_id: p.ref_id,
          status: p.status,
          platform: p.platform,
          expires_in: max(0, 160 - (System.system_time(:second) - p.created_at))
        }
      end)

    json(conn, %{pending: pending})
  end

  ## ── Automation injector ───────────────────────────────────────────────

  # POST /api/inject
  #   {"to": "<jid>", "node": {<WABinary node JSON>}}            -> deliver node
  #   {"to": "<jid>", "from": "<jid>", "type": "text", "text": "…"}
  #                                                              -> build a <message>
  # Delivered to the connected session for `to` (or queued offline).
  def inject(conn, params) do
    to = to_string(params["to"] || "")

    node =
      cond do
        is_map(params["node"]) -> params["node"]
        to != "" -> WA.Session.inject_message_node(params)
        true -> nil
      end

    cond do
      to == "" or node == nil ->
        conn
        |> put_status(:bad_request)
        |> json(%{ok: false, error: "to and (node | text/type) required"})

      true ->
        result = WA.Session.inject(to, node)
        json(conn, Map.put(result, :ok, true))
    end
  end

  def approve(conn, %{"ref" => ref} = params) do
    code = String.trim(to_string(params["code"] || ""))

    if code == "" do
      json(conn, %{
        ok: false,
        error: "code required (the 8-character pairing code shown by the client)"
      })
    else
      case WA.Features.Pairing.approve(ref, code) do
        :ok ->
          json(conn, %{ok: true, ref_id: ref})

        {:error, reason} ->
          conn
          |> put_status(:bad_request)
          |> json(%{ok: false, error: inspect(reason)})
      end
    end
  end

  def accounts(conn, _params) do
    json(conn, %{accounts: WA.Core.Accounts.list_accounts()})
  end

  def mobile_registrations(conn, _params) do
    json(conn, %{pending: WA.Features.MobileRegistration.list_pending()})
  end

  def devices(conn, _params) do
    devices = WA.Core.Store.list_devices() |> Enum.map(fn {_jid, d} -> d end)
    json(conn, %{devices: devices})
  end

  def device_remove(conn, %{"jid" => jid}) do
    case WA.Core.Devices.remove(jid) do
      {:ok, device} ->
        json(conn, %{ok: true, removed: device["jid"]})

      {:error, reason} ->
        conn |> put_status(:not_found) |> json(%{ok: false, error: inspect(reason)})
    end
  end

  def account_remove(conn, %{"phone" => phone}) do
    case WA.Core.Accounts.remove_account(phone) do
      :ok ->
        json(conn, %{ok: true, removed: phone})

      {:error, reason} ->
        conn |> put_status(:not_found) |> json(%{ok: false, error: inspect(reason)})
    end
  end

  @doc "Admin: forcibly close live sessions registered under a JID."
  def kick_session(conn, %{"jid" => jid}) do
    pids =
      Registry.lookup(WA.SessionRegistry, {:jid, jid})
      |> Enum.map(&elem(&1, 0))

    Enum.each(pids, &GenServer.cast(&1, :kick))
    json(conn, %{ok: true, jid: jid, kicked: length(pids)})
  end

  @doc "Admin: drop all queued stanzas for a JID."
  def queue_clear(conn, %{"jid" => jid}) do
    items = WA.Core.Store.take_queue(jid)
    json(conn, %{ok: true, jid: jid, cleared: length(items)})
  end

  def newsletters(conn, _params) do
    list =
      WA.Features.Newsletters.list_all()
      |> Enum.map(fn n ->
        %{
          jid: n["jid"],
          name: n["name"],
          description: n["description"],
          owner: n["owner"],
          subscribers: n["subscribers"] || [],
          invite: n["invite"],
          created_at: n["created_at"]
        }
      end)

    json(conn, %{count: length(list), newsletters: list})
  end

  def queue(conn, %{"jid" => jid}) do
    json(conn, %{
      jid: jid,
      size: WA.Core.Store.queue_size(jid),
      items: WA.Core.Store.peek_queue(jid)
    })
  end

  ## ── Groups / media / prekeys (inspection) ─────────────────────────────

  def groups(conn, _params) do
    groups =
      WA.Features.Groups.list_all()
      |> Enum.map(&group_summary/1)

    json(conn, %{count: length(groups), groups: groups})
  end

  def group(conn, %{"jid" => jid}) do
    case WA.Features.Groups.get(jid) do
      nil -> json(conn, %{jid: jid, found: false})
      group -> json(conn, Map.put(group_summary(group), :found, true))
    end
  end

  def group_remove(conn, %{"jid" => jid}) do
    case WA.Features.Groups.delete(jid) do
      :ok ->
        json(conn, %{ok: true, removed: jid})

      {:error, reason} ->
        conn |> put_status(:not_found) |> json(%{ok: false, error: inspect(reason)})
    end
  end

  def media(conn, _params) do
    blobs = WA.Features.Media.list()
    json(conn, %{count: length(blobs), blobs: blobs})
  end

  def prekeys(conn, %{"jid" => jid}) do
    case WA.Core.Store.get(:signal, "prekeybundle:" <> jid) do
      nil ->
        json(conn, %{jid: jid, found: false})

      bundle ->
        keys = bundle["keys"] || []

        json(conn, %{
          jid: jid,
          found: true,
          one_time_keys: length(keys),
          key_ids: Enum.map(keys, fn k -> k["id"] end),
          skey_id: bundle["skey"]["id"]
        })
    end
  end

  def clear_prekeys(conn, %{"jid" => jid}) do
    :ok = WA.Core.Store.delete(:signal, "prekeybundle:" <> jid)
    :ok = WA.Core.Store.delete(:signal, "prekeys:" <> jid)
    json(conn, %{jid: jid, cleared: true})
  end

  def request_prekey_upload(conn, %{"jid" => jid}) do
    notif = %{
      "tag" => "notification",
      "attrs" => %{
        "id" => "enc-req-" <> Integer.to_string(System.unique_integer([:positive])),
        "type" => "encrypt",
        "from" => "s.whatsapp.net",
        "t" => Integer.to_string(System.system_time(:second))
      },
      "children" => [%{"tag" => "count", "attrs" => %{"value" => "0"}}]
    }

    pids = Registry.lookup(WA.SessionRegistry, {:jid, jid}) |> Enum.map(&elem(&1, 0))
    Enum.each(pids, &WA.Session.deliver(&1, notif))
    json(conn, %{jid: jid, delivered: length(pids)})
  end

  defp group_summary(group) do
    %{
      jid: group["jid"],
      id: group["id"],
      subject: group["subject"],
      description: group["description"],
      locked: group["locked"],
      announce: group["announce"],
      creator: group["creator"],
      creation: group["creation"],
      invite_code: group["invite_code"],
      addressing_mode: group["addressing_mode"],
      version: group["version"],
      ephemeral: group["ephemeral"] || 0,
      picture_id: group["picture_id"],
      is_parent: group["is_parent"] || false,
      linked_parent: group["linked_parent"],
      linked_groups: group["linked_groups"] || [],
      default_sub_group: group["default_sub_group"] || false,
      participants:
        Enum.map(group["participants"] || [], fn p ->
          %{jid: p["jid"], lid: p["lid"], role: p["role"] || "member"}
        end)
    }
  end

  def business_catalog_get(conn, %{"jid" => jid}) do
    json(conn, WA.Session.IQ.Business.catalog_for(jid))
  end

  def business_catalog_set(conn, %{"jid" => jid} = params) do
    catalog = %{
      "products" => params["products"] || [],
      "collections" => params["collections"] || []
    }

    :ok = WA.Session.IQ.Business.put_catalog(jid, catalog)
    json(conn, %{ok: true})
  end

  def reset(conn, _params) do
    :ok = WA.Core.Telemetry.reset()
    json(conn, %{ok: true})
  end

  def appstate(conn, %{"jid" => jid}) do
    phone = jid |> String.split("@") |> hd()
    prefix = "appstate:" <> phone <> ":"

    cols =
      WA.Core.Store.all(:config)
      |> Enum.filter(fn {k, _} -> is_binary(k) and String.starts_with?(k, prefix) end)
      |> Enum.map(fn {k, v} ->
        patches = v["patches"] || []

        %{
          name: String.replace_prefix(k, prefix, ""),
          version: v["version"],
          patch_count: length(patches),
          entries:
            Enum.map(patches, fn p ->
              bytes = Base.decode64!(p["bytes"] || "")

              %{
                version: p["version"],
                kind: p["kind"],
                ts: p["ts"],
                bytes: byte_size(bytes),
                key_ids: syncd_key_ids(bytes),
                raw: p["bytes"]
              }
            end)
        }
      end)

    json(conn, %{jid: jid, collections: cols})
  end

  # Drop stored patches older than min_version for one collection (debug repair).
  def appstate_trim(conn, %{"jid" => jid} = params) do
    phone = jid |> String.split("@") |> hd()
    name = to_string(params["name"] || "")

    min_v =
      case Integer.parse(to_string(params["min_version"] || "0")) do
        {n, _} -> n
        _ -> 0
      end

    key = "appstate:" <> phone <> ":" <> name

    case WA.Core.Store.get(:config, key) do
      nil ->
        conn |> put_status(:not_found) |> json(%{ok: false, error: "collection not found"})

      stored ->
        patches = stored["patches"] || []

        kept =
          Enum.filter(patches, fn p ->
            case Integer.parse(to_string(p["version"] || "0")) do
              {v, _} -> v >= min_v
              _ -> false
            end
          end)

        :ok =
          WA.Core.Store.put(:config, key, %{"version" => stored["version"], "patches" => kept})

        json(conn, %{ok: true, name: name, kept: Enum.map(kept, & &1["version"])})
    end
  end

  # Replace a collection's stored patches/snapshots (debug repair / snapshot
  # injection). Body: {"name": "...", "entries": [{"version": N, "kind":
  # "patch"|"snapshot", "bytes": "<base64>"}]}
  def appstate_put(conn, %{"jid" => jid} = params) do
    phone = jid |> String.split("@") |> hd()
    name = to_string(params["name"] || "")
    key = "appstate:" <> phone <> ":" <> name

    entries =
      (params["entries"] || [])
      |> Enum.map(fn e ->
        %{
          "version" => e["version"],
          "kind" => e["kind"] || "patch",
          "bytes" => e["bytes"],
          "ts" => System.system_time(:second)
        }
      end)

    latest =
      entries
      |> Enum.map(fn e ->
        case Integer.parse(to_string(e["version"] || "0")) do
          {v, _} -> v
          _ -> 0
        end
      end)
      |> Enum.max(fn -> 0 end)

    :ok = WA.Core.Store.put(:config, key, %{"version" => latest, "patches" => entries})
    json(conn, %{ok: true, name: name, version: latest, entries: length(entries)})
  end

  def appstate_clear(conn, %{"jid" => jid} = params) do
    phone = jid |> String.split("@") |> hd()
    prefix = "appstate:" <> phone <> ":"

    names =
      case params["names"] do
        list when is_list(list) -> list
        s when is_binary(s) and s != "" -> String.split(s, ",")
        _ -> nil
      end

    keys =
      WA.Core.Store.all(:config)
      |> Enum.map(fn {k, _} -> k end)
      |> Enum.filter(fn k ->
        is_binary(k) and String.starts_with?(k, prefix) and
          (names == nil or String.replace_prefix(k, prefix, "") in names)
      end)

    Enum.each(keys, &WA.Core.Store.delete(:config, &1))
    json(conn, %{jid: jid, cleared: keys})
  end

  # Send <notification type="server_sync"> for a collection to every connected
  # device of the account (optionally excluding one jid), nudging a re-fetch.
  def appstate_notify(conn, %{"jid" => jid} = params) do
    phone = jid |> String.split("@") |> hd()
    name = to_string(params["name"] || "critical_block")
    version = to_string(params["version"] || "0")
    except = params["except"]

    account = WA.Core.Accounts.get_account(phone)

    delivered =
      case account do
        nil ->
          0

        acc ->
          now = Integer.to_string(System.system_time(:second))

          Enum.reduce(acc.devices || %{}, 0, fn {idx, _}, n ->
            dev = WA.Core.Accounts.device_jid(phone, idx)

            if dev == except do
              n
            else
              notif = %{
                "tag" => "notification",
                "attrs" => %{
                  "id" => "sync-" <> Integer.to_string(System.unique_integer([:positive])),
                  "type" => "server_sync",
                  "from" => "s.whatsapp.net",
                  "to" => dev,
                  "t" => now
                },
                "children" => [
                  %{"tag" => "collection", "attrs" => %{"name" => name, "version" => version}}
                ]
              }

              pids = Registry.lookup(WA.SessionRegistry, {:jid, dev}) |> Enum.map(&elem(&1, 0))
              Enum.each(pids, &WA.Session.deliver(&1, notif))
              n + length(pids)
            end
          end)
      end

    json(conn, %{jid: jid, name: name, version: version, delivered: delivered})
  end

  defp syncd_key_ids(bytes) do
    case WA.Codec.decode_proto("SyncdPatch", bytes) do
      {:ok, %{"fields" => fields}} ->
        key_ids_from_patch_fields(fields)

      _ ->
        case WA.Codec.decode_proto("SyncdSnapshot", bytes) do
          {:ok, %{"fields" => fields}} -> key_ids_from_patch_fields(fields)
          _ -> []
        end
    end
  rescue
    _ -> []
  end

  defp key_ids_from_patch_fields(fields) do
    fields
    |> Enum.flat_map(fn
      {_k, %{"wire" => "bytes", "value" => b64}} when is_binary(b64) ->
        with {:ok, inner} <- Base.decode64(b64),
             {:ok, %{"fields" => sub}} <- WA.Codec.decode_proto("SyncdPatch", inner) do
          key_ids_from_patch_fields(sub)
        else
          _ -> []
        end

      _ ->
        []
    end)
    |> Kernel.++(collect_key_ids(fields))
    |> Enum.uniq()
  end

  defp collect_key_ids(fields) do
    # keyId fields are "bytes" values of length 6-9 inside SyncdRecord /
    # SyncdMutation; without a schema we only scan nested byte strings that
    # decode as protobuf containing a single length-delimited blob.
    Enum.flat_map(fields, fn
      {k, %{"wire" => "bytes", "value" => b64}} when k in ["keyId", "index"] and is_binary(b64) ->
        case Base.decode64(b64) do
          {:ok, bin} -> [Base.encode16(bin, case: :lower)]
          _ -> []
        end

      _ ->
        []
    end)
  end

  defp int_param(params, key, default) do
    case Integer.parse(params[key] || "") do
      {n, ""} -> n
      _ -> default
    end
  end
end
