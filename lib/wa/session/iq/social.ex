defmodule WA.Session.IQ.Social do
  @moduledoc """
  Profile/group pictures (`w:profile:picture`), MEX queries (`w:mex`,
  newsletter follow/unfollow/create/subscribed/info) and business IQs
  (`w:biz`, `fb:thrift_iq`). All server-side metadata only — no message keys
  or payload decryption.
  """

  import WA.Core.JID, only: [is_group_jid: 1]
  import WA.Session.Helpers
  @numeric_code_regex Regex.import(~r/^[0-9]{6,}$/E)
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Features.Groups
  alias WA.Core.Store
  alias WA.Session.Group.IQ, as: GroupIQ

  def handle_picture_iq(state, node, child) do
    type = attr(node, "type") || "get"
    target = attr(node, "target") || state.jid

    cond do
      type == "set" and is_group_jid(target) ->
        group_picture_set(state, node, child, target)

      type == "set" ->
        profile_picture_set(state, node, child, target)

      type == "get" and child["tag"] == "picture" ->
        picture_get(state, node, target, child)

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  defp group_picture_set(state, node, child, group_jid) do
    case Groups.get(group_jid) do
      nil ->
        {:ok, push_iq_error(state, node, "item-not-found", 404)}

      group ->
        {admin?, _super, _member?} = GroupIQ.group_roles(group, state)

        if not admin? do
          {:ok, push_iq_error(state, node, "forbidden", 403)}
        else
          sender = state.jid
          pic_child = if child["tag"] == "picture", do: child, else: nil
          bytes = picture_bytes(pic_child)

          if is_binary(bytes) and bytes != "" do
            pic_id = new_picture_id()

            _info =
              store_picture_bytes(
                "group_picture:" <> group_jid,
                "gp-" <> pic_id,
                bytes,
                group_jid
              )

            {:ok, group} = Groups.update(group_jid, &Map.put(&1, "picture_id", pic_id))
            change = Codec.node("set", %{"jid" => group_jid, "author" => sender, "id" => pic_id})
            state = notify_group_picture(state, group, change)
            {:ok, push_iq_result(state, node, [Codec.node("picture", %{"id" => pic_id})])}
          else
            :ok = Store.delete(:config, "group_picture:" <> group_jid)
            {:ok, group} = Groups.update(group_jid, &Map.put(&1, "picture_id", nil))
            change = Codec.node("delete", %{"jid" => group_jid, "author" => sender})
            state = notify_group_picture(state, group, change)
            {:ok, push_iq_result(state, node, [])}
          end
        end
    end
  end

  defp profile_picture_set(state, node, child, target) do
    owner = picture_owner(target)
    sender = state.jid
    pic_child = if child["tag"] == "picture", do: child, else: nil
    bytes = picture_bytes(pic_child)

    {state, result_children} =
      if is_binary(bytes) and bytes != "" do
        pic_id = new_picture_id()
        _info = store_picture_bytes("profile_picture:" <> owner, "pp-" <> pic_id, bytes, owner)
        change = Codec.node("set", %{"jid" => owner, "author" => sender, "id" => pic_id})
        {notify_own_picture(state, change), [Codec.node("picture", %{"id" => pic_id})]}
      else
        :ok = delete_picture("profile_picture:" <> owner)
        change = Codec.node("delete", %{"jid" => owner, "author" => sender})
        {notify_own_picture(state, change), []}
      end

    {:ok, push_iq_result(state, node, result_children)}
  end

  defp picture_get(state, node, target, child) do
    info =
      if is_group_jid(target) do
        Store.get(:config, "group_picture:" <> target)
      else
        Store.get(:config, "profile_picture:" <> picture_owner(target))
      end

    cond do
      not is_group_jid(target) and not profile_picture_visible?(state, target) ->
        {:ok, push_iq_error(state, node, "not-authorized", 401)}

      info == nil ->
        {:ok, push_iq_error(state, node, "item-not-found", 404)}

      attr(child, "id") == public_picture_id(info["id"]) ->
        {:ok,
         push_iq_result(state, node, [
           Codec.node("picture", %{"id" => public_picture_id(info["id"]), "status" => "304"})
         ])}

      true ->
        attrs = picture_attrs(info, attr(child, "type") || "image", state)
        {:ok, push_iq_result(state, node, [Codec.node("picture", attrs)])}
    end
  end

  # A user's profile picture is gated by their `profile` privacy setting.
  defp profile_picture_visible?(state, target) do
    phone =
      case String.split(target, "@", parts: 2) do
        [user_dev, "lid"] ->
          lid_user = user_dev |> String.split(":") |> hd()

          case Accounts.get_account_by_lid(lid_user) do
            %{phone: p} -> to_string(p)
            _ -> nil
          end

        [user_dev, _] ->
          user_dev |> String.split(":") |> hd()

        _ ->
          nil
      end

    cond do
      phone == nil ->
        true

      Accounts.get_account(phone) == nil ->
        true

      true ->
        WA.Session.Privacy.visible?(phone, "profile", state.jid)
    end
  end

  defp picture_owner(target) do
    owner = strip_device(target)

    case String.split(owner, "@", parts: 2) do
      [user_dev, "lid"] ->
        lid_user = user_dev |> String.split(":") |> hd()

        case Accounts.get_account_by_lid(lid_user) do
          %{phone: p} when not is_nil(p) -> Accounts.phone_jid(to_string(p))
          _ -> owner
        end

      _ ->
        owner
    end
  end

  def picture_attrs(info, type \\ "image", state \\ nil) do
    host =
      case state do
        nil -> Application.get_env(:privwa, :media_host, "127.0.0.1:4443")
        st -> WA.Features.Media.url_host_for_state(st)
      end

    direct = info["path"] <> "?auth=local"

    %{
      "id" => public_picture_id(info["id"]),
      "type" => type,
      "url" => WA.Features.Media.url_for(host, direct),
      "direct_path" => direct,
      "hash" => info["hash"] || ""
    }
  end

  def group_picture_attrs(group, state \\ nil) do
    case Store.get(:config, "group_picture:" <> (group["jid"] || "")) do
      nil ->
        if group["picture_id"] do
          %{
            "id" => group["picture_id"],
            "type" => "image",
            "url" => "",
            "direct_path" => "",
            "hash" => ""
          }
        else
          nil
        end

      info ->
        picture_attrs(info, "image", state)
    end
  end

  defp store_picture_bytes(config_key, token, bytes, owner) do
    path = "/mms/image/" <> token

    :ok =
      WA.Features.Media.put(path, bytes, %{
        "type" => "image",
        "kind" => "picture",
        "owner" => owner
      })

    hash = Base.encode64(:crypto.hash(:sha256, bytes))
    pic_id = token |> String.split("-", parts: 2) |> List.last()

    info = %{
      "id" => pic_id,
      "path" => path,
      "hash" => hash,
      "size" => byte_size(bytes)
    }

    :ok = Store.put(:config, config_key, info)
    info
  end

  defp delete_picture(config_key) do
    case Store.get(:config, config_key) do
      %{"path" => path} when is_binary(path) -> _ = WA.Features.Media.delete(path)
      _ -> :ok
    end

    Store.delete(:config, config_key)
  end

  defp picture_bytes(%{"content_b64" => b64}) when is_binary(b64) do
    case Base.decode64(b64) do
      {:ok, bin} -> bin
      :error -> nil
    end
  end

  defp picture_bytes(%{"content" => c}) when is_binary(c) and c != "", do: c
  defp picture_bytes(_), do: nil

  # Notify all member devices of a group that its picture changed.
  defp notify_group_picture(state, group, change) do
    now = Integer.to_string(System.system_time(:second))

    base = %{
      "id" => "pic-" <> random_suffix(),
      "type" => "picture",
      "from" => group["jid"],
      "t" => now
    }

    Enum.reduce(Groups.member_device_jids(group), state, fn target, acc ->
      attrs = Map.put(base, "to", strip_device(target))
      notification = %{"tag" => "notification", "attrs" => attrs, "children" => [change]}
      {:ok, acc} = deliver_one(acc, notification, target)
      acc
    end)
  end

  # Notify the user's own devices (multi-device sync) of a profile picture change.
  defp notify_own_picture(state, change) do
    now = Integer.to_string(System.system_time(:second))
    user = strip_device(state.jid || "")
    base = %{"id" => "pic-" <> random_suffix(), "type" => "picture", "from" => user, "t" => now}
    targets = [state.jid, state.lid] |> Enum.reject(&is_nil/1)

    Enum.reduce(targets, state, fn target, acc ->
      attrs = Map.put(base, "to", target)
      notification = %{"tag" => "notification", "attrs" => attrs, "children" => [change]}
      {:ok, acc} = deliver_one(acc, notification, target)
      acc
    end)
  end

  defp new_picture_id do
    Integer.to_string(rem(System.system_time(:millisecond), 2_000_000_000))
  end

  @doc "Public picture id: clamp legacy 64-bit ids to int32-safe values."
  def public_picture_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {n, _} -> Integer.to_string(rem(abs(n), 2_000_000_000))
      :error -> id
    end
  end

  def public_picture_id(id), do: id

  ## ── Contact / business QR links (xmlns="w:qr") ───────────────────────

  def handle_qr_iq(state, node, child) do
    type = attr(node, "type") || "get"
    phone = state.phone || phone_part(state.jid || "")

    cond do
      type == "set" and child["tag"] == "qr" and attr(child, "type") == "contact" ->
        key = "contact_qr:" <> phone
        action = attr(child, "action") || "get"

        code =
          if action == "revoke" or Store.get(:config, key) == nil do
            new_code = random_qr_code()
            :ok = Store.put(:config, key, new_code)
            :ok = Store.put(:config, "qr_contact:" <> new_code, phone)
            new_code
          else
            Store.get(:config, key)
          end

        {:ok, push_iq_result(state, node, [Codec.node("qr", %{"code" => code})])}

      type == "get" and child["tag"] == "qr" ->
        code = attr(child, "code") || ""

        phone =
          Store.get(:config, "qr_contact:" <> code) ||
            if(Regex.match?(@numeric_code_regex, code), do: code, else: nil)

        case phone && Accounts.get_account(phone) do
          %{} = _account ->
            qr =
              Codec.node(
                "qr",
                %{
                  "jid" => Accounts.phone_jid(phone),
                  "notify" => "",
                  "type" => "contact"
                },
                [Codec.node("business", %{"is_signed" => "false"})]
              )

            {:ok, push_iq_result(state, node, [qr])}

          _ ->
            {:ok, push_iq_error(state, node, "item-not-found", 404)}
        end

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  defp random_qr_code do
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _ <- 1..20, into: "", do: String.at(alphabet, :rand.uniform(String.length(alphabet)) - 1)
  end

  ## ── Bots (xmlns="bot") ───────────────────────────────────────────────

  def handle_bot_iq(state, node, _child) do
    bot =
      Codec.node("bot", %{"v" => "2"}, [
        Codec.node("section", %{"type" => "all"})
      ])

    {:ok, push_iq_result(state, node, [bot])}
  end

  ## ── Terms of service (xmlns="tos") ───────────────────────────────────

  def handle_tos_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "get"

    case {type, child["tag"]} do
      {"set", "notice"} ->
        notice = attr(child, "id")

        if is_binary(notice) and notice != "",
          do: Store.put(:config, "tos:" <> phone <> ":" <> notice, attr(child, "stage") || "")

        t = Integer.to_string(System.system_time(:second))

        {:ok,
         push_iq_result(state, node, [
           Codec.node("notice", %{
             "id" => notice || "0",
             "stage" => attr(child, "stage") || "0",
             "t" => t
           })
         ])}

      {"set", "trackable"} ->
        {:ok,
         push_iq_result(state, node, [
           Codec.node("trackable", %{
             "id" => attr(child, "id") || "0",
             "result" => attr(child, "result") || "0"
           })
         ])}

      {"get", "get_user_disclosures"} ->
        t = Integer.to_string(System.system_time(:second))

        {:ok,
         push_iq_result(state, node, [
           Codec.node("notice", %{
             "id" => "0",
             "t" => t,
             "version" => "1",
             "type" => "1",
             "stage" => "0"
           })
         ])}

      {"get", "get_disclosure_stage_by_id"} ->
        t = Integer.to_string(System.system_time(:second))

        {:ok,
         push_iq_result(state, node, [
           Codec.node("notice", %{"id" => attr(child, "id") || "0", "t" => t, "stage" => "0"})
         ])}

      {"get", "request"} ->
        # <request><notice id=…/></request>: TOS notice lookup by id.
        notice = Codec.child(child, "notice")
        notice_id = (notice && attr(notice, "id")) || ""

        if notice_id != "" do
          t = Integer.to_string(System.system_time(:second))

          {:ok,
           push_iq_result(state, node, [
             Codec.node("notice", %{"id" => notice_id, "stage" => "0", "t" => t})
           ])}
        else
          {:ok, push_iq_result(state, node, [])}
        end

      {"set", "delete"} ->
        notice_id = attr(child, "id")

        if is_binary(notice_id) and notice_id != "",
          do: Store.delete(:config, "tos:" <> phone <> ":" <> notice_id)

        {:ok, push_iq_result(state, node, [])}

      {"set", "request"} ->
        # session_update: acknowledge the session TOS refresh.
        {:ok, push_iq_result(state, node, [])}

      _ ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  def handle_blocklist_iq(state, node, child) do
    type = attr(node, "type") || "get"
    phone = state.phone || phone_part(state.jid || "")
    key = "blocklist:" <> phone
    entries = Store.get(:config, key) || []

    if type == "set" do
      blocklist_update(state, node, child, key, entries)
    else
      blocklist_get(state, node, child, entries)
    end
  end

  defp blocklist_get(state, node, child, entries) do
    current = blocklist_dhash(entries)

    if child["tag"] == "item" and attr(child, "dhash") == current do
      {:ok, push_iq_result(state, node, [])}
    else
      {:ok, push_iq_result(state, node, [blocklist_list_node(entries, current)])}
    end
  end

  defp blocklist_update(state, node, child, key, entries) do
    old_hash = blocklist_dhash(entries)
    changes = parse_blocklist_changes(child)

    entries =
      Enum.reduce(changes, entries, fn {jid, pn_jid, action}, acc ->
        acc = Enum.reject(acc, &(&1["jid"] == jid))

        if action == "block" do
          entry = %{"jid" => jid, "active" => true} |> Map.put("pn_jid", pn_jid || jid)
          acc ++ [entry]
        else
          acc
        end
      end)

    new_hash = blocklist_dhash(entries)
    :ok = Store.put(:config, key, entries)
    state = notify_blocklist(state, changes, old_hash, new_hash)
    {:ok, push_iq_result(state, node, [blocklist_list_node(entries, new_hash)])}
  end

  defp parse_blocklist_changes(child) do
    cond do
      child["tag"] in ["block", "unblock"] ->
        action = child["tag"]

        Codec.children(child)
        |> Enum.filter(&(&1["tag"] == "item"))
        |> Enum.map(fn item ->
          jid = attr(item, "jid") || ""
          pn = attr(item, "pn_jid") || if(WA.Core.JID.pn?(jid), do: jid, else: nil)
          {jid, pn, action}
        end)

      child["tag"] == "item" ->
        jid = attr(child, "jid") || ""
        action = attr(child, "action") || "block"
        pn = attr(child, "pn_jid") || if(WA.Core.JID.pn?(jid), do: jid, else: nil)
        [{jid, pn, action}]

      child["tag"] == "list" ->
        Codec.children(child)
        |> Enum.filter(&(&1["tag"] == "item"))
        |> Enum.flat_map(fn item ->
          if attr(item, "jid") do
            jid = attr(item, "jid")
            action = attr(item, "action") || "block"
            pn = attr(item, "pn_jid") || if(WA.Core.JID.pn?(jid), do: jid, else: nil)
            [{jid, pn, action}]
          else
            []
          end
        end)

      true ->
        []
    end
  end

  defp blocklist_list_node(entries, dhash) do
    items =
      entries
      |> Enum.sort_by(& &1["jid"])
      |> Enum.map(fn e ->
        attrs =
          %{"jid" => e["jid"], "active" => "true"}
          |> maybe_attr("pn_jid", e["pn_jid"])

        Codec.node("item", attrs)
      end)

    Codec.node("list", %{"dhash" => dhash, "addressing_mode" => "lid"}, items)
  end

  defp blocklist_dhash(entries) do
    joined = entries |> Enum.map(& &1["jid"]) |> Enum.sort() |> Enum.join(",")
    <<head::binary-size(6), _::binary>> = :crypto.hash(:sha256, joined)
    "2:" <> Base.encode64(head, padding: false)
  end

  defp notify_blocklist(state, changes, old_hash, new_hash) do
    phone = state.phone || phone_part(state.jid || "")

    case Accounts.get_account(phone) do
      nil ->
        state

      account ->
        now = Integer.to_string(System.system_time(:second))
        own_pn = Accounts.phone_jid(phone)

        change_nodes =
          Enum.map(changes, fn {jid, _pn, action} ->
            Codec.node("item", %{"jid" => jid, "action" => action})
          end)

        blocklist =
          Codec.node(
            "blocklist",
            %{"action" => "modify", "dhash" => new_hash, "prev_dhash" => old_hash},
            change_nodes
          )

        Enum.reduce(account.devices || %{}, state, fn {idx, _device}, acc ->
          dev = Accounts.device_jid(phone, idx)

          if dev == state.jid do
            acc
          else
            notif =
              Codec.node(
                "notification",
                %{
                  "id" => "bl-" <> random_suffix(),
                  "type" => "account_sync",
                  "from" => own_pn,
                  "to" => dev,
                  "t" => now
                },
                [blocklist]
              )

            {:ok, acc} = deliver_one(acc, notif, dev)
            acc
          end
        end)
    end
  end

  ## ── Business IQs (xmlns="w:biz" / "fb:thrift_iq") ────────────────────

  @business_features ~w(meta_verified marketing_messages genai genai_image meta_one bb_pro)

  def business_eligibility_children(child) do
    requested =
      (child["attrs"] || %{})
      |> Enum.filter(fn {k, v} -> k in @business_features and v in ["true", true] end)
      |> Enum.map(&elem(&1, 0))

    requested
    |> Enum.uniq()
    |> Enum.map(fn feature ->
      status =
        case feature do
          "bb_pro" -> "ELIGIBLE_TO_ONBOARD"
          _ -> "SUCCESS"
        end

      Codec.node(feature, %{"status" => status})
    end)
  end

  def handle_business_profile_iq(state, node, child) do
    if attr(node, "type") == "set" do
      profile = Codec.child(child, "profile") || child
      jid = attr(profile, "jid") || state.jid
      stored = Store.get(:config, "business_profile:" <> jid) || %{}

      updated =
        Enum.reduce(["address", "email", "description", "website"], stored, fn key, acc ->
          case Codec.child(profile, key) do
            nil -> acc
            c -> Map.put(acc, key, text_content(c) || "")
          end
        end)

      updated =
        case Codec.child(profile, "cover_photo") do
          nil -> updated
          c -> Map.put(updated, "cover_photo", attr(c, "id") || "")
        end

      :ok = Store.put(:config, "business_profile:" <> jid, updated)
      {:ok, push_iq_result(state, node, [])}
    else
      profile_child = Codec.child(child, "profile")
      jid = (profile_child && attr(profile_child, "jid")) || state.jid
      stored = Store.get(:config, "business_profile:" <> jid) || %{}

      # Only include non-empty text nodes (WA Web's contentString() throws on empty).
      text_children =
        [
          {"address", stored["address"]},
          {"email", stored["email"]},
          {"description", stored["description"]},
          {"website", stored["website"]}
        ]
        |> Enum.filter(fn {_t, v} -> is_binary(v) and v != "" end)
        |> Enum.map(fn {t, v} -> Codec.text_node(t, %{}, v) end)

      profile =
        Codec.node(
          "profile",
          %{"jid" => jid, "tag" => attr(profile_child, "tag") || "1"},
          text_children ++
            cover_photo_node(stored) ++
            [
              Codec.node("business_hours", %{"timezone" => "UTC"}, []),
              Codec.node("categories", %{}, []),
              Codec.node("profile_options", %{}, []),
              Codec.node("aea_account_type", %{"value" => ""})
            ]
        )

      {:ok,
       push_iq_result(state, node, [
         Codec.node("business_profile", %{"v" => "244"}, [profile])
       ])}
    end
  end

  # <cover_photo> content must be a valid URL (WA Web runs new URL(content));
  # omit the node entirely unless we have one.
  defp cover_photo_node(%{"cover_photo" => url}) when is_binary(url) do
    if String.starts_with?(url, "http://") or String.starts_with?(url, "https://") do
      [Codec.text_node("cover_photo", %{"id" => url}, url)]
    else
      []
    end
  end

  defp cover_photo_node(_), do: []
end
