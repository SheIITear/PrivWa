defmodule WA.Session.Privacy do
  @moduledoc """
  Account-level privacy/status/push state IQs:
    * `xmlns="privacy"` — privacy settings get/set + trusted-contact privacy
      tokens (`<tokens><token jid t type/></tokens>`)
    * `xmlns="disappearing_mode"` — default disappearing-message timer
    * `xmlns="status"` — status broadcast privacy lists
    * `xmlns="urn:xmpp:whatsapp:push"` — push notification settings/config
    * `xmlns="urn:xmpp:whatsapp:dirty"` — dirty-bit cleaning
  Settings are persisted per account and privacy changes are pushed to the
  account's other devices as `<notification type="account_sync"><privacy>…`.
  """

  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Core.Store
  @defaults [
    {"last", "all"},
    {"online", "all"},
    {"profile", "all"},
    {"status", "all"},
    {"groupadd", "all"},
    {"readreceipts", "all"},
    {"calladd", "all"},
    {"messages", "all"},
    {"defense", "off"},
    {"stickers", "contacts"}
  ]

  ## ── Public state accessors (used by usync / routing / tests) ──────────

  def privacy_settings(phone) do
    stored = Store.get(:config, "privacy:" <> to_string(phone)) || %{}
    Map.new(@defaults, fn {name, default} -> {name, Map.get(stored, name, default)} end)
  end

  def status_text(phone), do: Store.get(:config, "account_status:" <> to_string(phone))
  def status_ts(phone), do: Store.get(:config, "account_status_ts:" <> to_string(phone)) || 0
  def username(phone), do: Store.get(:config, "username:" <> to_string(phone))
  def push_name(phone), do: Store.get(:config, "push_name:" <> to_string(phone))

  def set_push_name(phone, name) when is_binary(name) and name != "" do
    Store.put(:config, "push_name:" <> to_string(phone), name)
  end

  def set_push_name(_phone, _name), do: :ok

  # Disallowed list ("My contacts except…") for a privacy category.
  def disallowed_list(phone, category) do
    Store.get(:config, "privacy_list:" <> to_string(phone) <> ":" <> to_string(category)) || []
  end

  def disallowed_dhash(phone, category) do
    list_dhash(disallowed_list(phone, category))
  end

  # Whether `requester_jid` is allowed to see `category` (last/profile/status/
  # online/…) of the account `target_phone`. The server has no address book, so
  # every registered account counts as a contact (same model as status
  # broadcast fan-out); allow/deny lists narrow it.
  def visible?(target_phone, category, requester_jid) do
    target = to_string(target_phone)
    requester = requester_phone(requester_jid)

    if requester != nil and requester == target do
      true
    else
      case Map.get(privacy_settings(target), to_string(category), "all") do
        "all" -> true
        "none" -> false
        "contacts" -> known_account?(requester)
        "known" -> known_account?(requester)
        "contact_blacklist" -> known_account?(requester) and not in_disallowed?(target, category, requester)
        "match_last_seen" -> visible?(target, "last", requester_jid)
        _ -> true
      end
    end
  end

  defp known_account?(phone), do: is_binary(phone) and Accounts.get_account(phone) != nil

  defp requester_phone(jid) when is_binary(jid) do
    if WA.Core.JID.lid?(jid) do
      lid_user = jid |> String.split("@", parts: 2) |> hd() |> String.split(":") |> hd()

      case Accounts.get_account_by_lid(lid_user) do
        %{phone: phone} -> to_string(phone)
        _ -> nil
      end
    else
      phone = phone_part(jid)
      if phone != "" and Accounts.get_account(phone) != nil, do: phone, else: nil
    end
  end

  defp requester_phone(_), do: nil

  defp in_disallowed?(target, category, requester_phone) do
    Enum.any?(disallowed_list(target, category), fn e ->
      entry_phone(e) == requester_phone
    end)
  end

  defp entry_phone(e) do
    cond do
      is_binary(e["pn_jid"]) and e["pn_jid"] != "" ->
        phone_part(e["pn_jid"])

      is_binary(e["jid"]) and WA.Core.JID.lid?(e["jid"]) ->
        lid_user = e["jid"] |> String.split("@", parts: 2) |> hd() |> String.split(":") |> hd()

        case Accounts.get_account_by_lid(lid_user) do
          %{phone: phone} -> to_string(phone)
          _ -> nil
        end

      is_binary(e["jid"]) and e["jid"] != "" ->
        phone_part(e["jid"])

      true ->
        nil
    end
  end

  def set_username(phone, username) when is_binary(username) do
    phone = to_string(phone)
    old = Store.get(:config, "username:" <> phone)
    if is_binary(old) and old != "", do: Store.delete(:config, "username_owner:" <> old)
    :ok = Store.put(:config, "username:" <> phone, username)
    :ok = Store.put(:config, "username_owner:" <> username, phone)
    :ok
  end

  def remove_username(phone) when is_binary(phone) do
    case Store.get(:config, "username:" <> phone) do
      old when is_binary(old) and old != "" -> Store.delete(:config, "username_owner:" <> old)
      _ -> :ok
    end

    :ok = Store.delete(:config, "username:" <> phone)
    :ok
  end

  def username_owner(username), do: Store.get(:config, "username_owner:" <> to_string(username))
  def disappearing_seconds(phone), do: Store.get(:config, "disappearing_mode:" <> to_string(phone)) || 0
  def push_config(phone), do: Store.get(:config, "push_config:" <> to_string(phone))

  def set_status(phone, text) when is_binary(text) do
    phone = to_string(phone)
    :ok = Store.put(:config, "account_status:" <> phone, text)
    :ok = Store.put(:config, "account_status_ts:" <> phone, System.system_time(:second))
    :ok
  end

  def status_privacy(phone) do
    Store.get(:config, "status_privacy:" <> to_string(phone)) ||
      [%{"type" => "contacts", "default" => true, "list" => []}]
  end

  ## ── privacy namespace ────────────────────────────────────────────────

  def handle_privacy_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "get"

    cond do
      child["tag"] == "tokens" ->
        privacy_tokens(state, node, child, phone)

      orgs_list_child(child) != nil ->
        privacy_orgs_list(state, node, child, phone, type)

      type == "set" ->
        privacy_set(state, node, child, phone)

      list_query(child) != nil ->
        privacy_list_get(state, node, list_query(child), phone)

      true ->
        # Privacy settings and the contact-blacklist / disallowed-list-PN
        # queries all send the same `<privacy/>` request shape; answer with
        # the categories plus a (currently empty) `<list>` node so both
        # parsers find their child.
        {:ok, push_iq_result(state, node, [privacy_node(phone, true)])}
    end
  end

  # `<privacy><list name="last" value="contact_blacklist"/></privacy>` asks for
  # one category's disallowed list.
  defp list_query(%{"tag" => "privacy"} = child) do
    case Codec.child(child, "list") do
      %{"tag" => "list"} = l -> l
      _ -> nil
    end
  end

  defp list_query(_), do: nil

  defp privacy_list_get(state, node, list_node, phone) do
    category = attr(list_node, "name") || ""
    entries = disallowed_list(phone, category)

    user_nodes =
      Enum.map(entries, fn e ->
        %{"jid" => e["jid"] || ""}
        |> maybe_attr("pn_jid", e["pn_jid"])
        |> then(&Codec.node("user", &1))
      end)

    attrs = %{
      "name" => category,
      "value" => attr(list_node, "value") || "contact_blacklist",
      "dhash" => list_dhash(entries)
    }

    list = Codec.node("list", attrs, user_nodes)
    {:ok, push_iq_result(state, node, [Codec.node("privacy", %{"addressing_mode" => "lid"}, [list])])}
  end

  ## ── orgs list (privacy orgs_list) ────────────────────────────────────

  defp orgs_list_child(child) do
    if child["tag"] == "privacy", do: Codec.child(child, "orgs_list"), else: nil
  end

  defp privacy_orgs_list(state, node, child, phone, type) do
    key = "privacy_orgs:" <> phone
    orgs_child = orgs_list_child(child)

    if type == "set" do
      name = attr(orgs_child, "name") || ""

      orgs =
        Codec.children(orgs_child)
        |> Enum.filter(&(&1["tag"] == "org"))
        |> Enum.map(fn o -> %{"org_id" => attr(o, "org_id") || ""} end)

      :ok = Store.put(:config, key, %{"name" => name, "orgs" => orgs})
      {:ok, push_iq_result(state, node, [Codec.node("privacy", %{}, [orgs_list_node(name, orgs)])])}
    else
      stored = Store.get(:config, key) || %{"name" => attr(orgs_child, "name") || "", "orgs" => []}
      {:ok, push_iq_result(state, node, [Codec.node("privacy", %{}, [orgs_list_node(stored["name"], stored["orgs"])])])}
    end
  end

  defp orgs_list_node(name, orgs) do
    org_nodes = Enum.map(orgs, fn o -> Codec.node("org", %{"org_id" => o["org_id"] || ""}) end)

    attrs =
      %{"dhash" => orgs_dhash(orgs)}
      |> maybe_attr("name", if(is_binary(name) and name != "", do: name, else: nil))

    Codec.node("orgs_list", attrs, org_nodes)
  end

  defp orgs_dhash(orgs) do
    joined = orgs |> Enum.map(&(&1["org_id"] || "")) |> Enum.sort() |> Enum.join(",")
    <<head::binary-size(6), _::binary>> = :crypto.hash(:sha256, joined)
    "2:" <> Base.encode64(head, padding: false)
  end

  defp privacy_tokens(state, node, child, phone) do
    key = "privacy_tokens:" <> phone
    stored = Store.get(:config, key) || []

    incoming =
      Codec.children(child)
      |> Enum.filter(&(&1["tag"] == "token"))
      |> Enum.map(fn t ->
        %{
          "jid" => attr(t, "jid") || "",
          "t" => attr(t, "t") || Integer.to_string(System.system_time(:second)),
          "type" => attr(t, "type") || "trusted_contact"
        }
      end)

    all =
      Enum.reduce(incoming, stored, fn tok, acc ->
        Enum.reject(acc, &(&1["jid"] == tok["jid"])) ++ [tok]
      end)

    :ok = Store.put(:config, key, all)

    token_nodes =
      Enum.map(all, fn t ->
        Codec.node("token", %{"jid" => t["jid"], "t" => t["t"], "type" => t["type"]})
      end)

    {:ok, push_iq_result(state, node, [Codec.node("tokens", %{}, token_nodes)])}
  end

  defp privacy_set(state, node, child, phone) do
    changes =
      Codec.children(child)
      |> Enum.filter(&(&1["tag"] == "category"))
      |> Enum.map(fn c ->
        %{
          "name" => attr(c, "name") || "",
          "value" => attr(c, "value") || "",
          "users" => Codec.children(c) |> Enum.filter(&(&1["tag"] == "user"))
        }
      end)
      |> Enum.reject(fn c -> c["name"] == "" end)

    current = privacy_settings(phone)

    updated =
      Enum.reduce(changes, current, fn c, acc -> Map.put(acc, c["name"], c["value"]) end)

    :ok = Store.put(:config, "privacy:" <> phone, updated)

    Enum.each(changes, fn c ->
      if c["users"] != [], do: apply_disallowed_changes(phone, c["name"], c["users"])
    end)

    state =
      if changes != [] do
        state =
          notify_account_sync(state, phone, [
            Codec.node(
              "privacy",
              %{},
              Enum.map(changes, fn c ->
                Codec.node("category", %{"name" => c["name"], "value" => c["value"]})
              end)
            )
          ])

        token = privacy_token_for(phone)
        t = Integer.to_string(System.system_time(:second))

        token_node =
          Codec.node("tokens", %{}, [
            Codec.bin_node("token", %{"type" => "trusted_contact", "t" => t}, token)
          ])

        notify_other_accounts(
          state,
          phone,
          "privacy_token",
          Accounts.phone_jid(phone),
          state.lid,
          [token_node]
        )
      else
        state
      end

    resp_categories =
      Enum.map(changes, fn c ->
        dhash = if c["value"] == "contact_blacklist", do: disallowed_dhash(phone, c["name"]), else: nil

        %{"name" => c["name"], "value" => c["value"]}
        |> maybe_attr("dhash", dhash)
        |> then(&Codec.node("category", &1))
      end)

    {:ok, push_iq_result(state, node, [Codec.node("privacy", %{}, resp_categories)])}
  end

  defp apply_disallowed_changes(phone, category, user_nodes) do
    key = "privacy_list:" <> to_string(phone) <> ":" <> category
    stored = Store.get(:config, key) || []

    updated =
      Enum.reduce(user_nodes, stored, fn u, acc ->
        jid = attr(u, "jid") || ""
        pn = attr(u, "pn_jid")
        action = attr(u, "action") || "add"

        if jid == "" do
          acc
        else
          acc =
            Enum.reject(acc, fn e ->
              e["jid"] == jid or
                (is_binary(pn) and pn != "" and (e["pn_jid"] == pn or e["jid"] == pn))
            end)

          if action in ["add", "block", "opt_out"] do
            acc ++ [%{"jid" => jid} |> maybe_attr("pn_jid", if(is_binary(pn) and pn != "", do: pn, else: nil))]
          else
            acc
          end
        end
      end)

    :ok = Store.put(:config, key, updated)
  end

  defp privacy_node(phone, with_lists) do
    settings = privacy_settings(phone)

    children =
      Enum.map(@defaults, fn {name, _default} ->
        Codec.node("category", %{"name" => name, "value" => Map.get(settings, name, "all")})
      end)

    children =
      if with_lists, do: children ++ [Codec.node("list", %{"dhash" => list_dhash([])}, [])], else: children

    Codec.node("privacy", %{}, children)
  end

  ## ── disappearing_mode namespace ──────────────────────────────────────

  def handle_disappearing_mode_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "get"

    if type == "set" do
      duration = parse_int(attr(child, "duration"), 0)
      :ok = Store.put(:config, "disappearing_mode:" <> phone, duration)

      change =
        Codec.node("disappearing_mode", %{
          "duration" => Integer.to_string(duration),
          "t" => Integer.to_string(System.system_time(:second))
        })

      # Sync the default timer to the account's other devices and contacts.
      state = notify_own_devices(state, phone, "disappearing_mode", [change], state.jid)
      state = notify_other_accounts(state, phone, "disappearing_mode", state.jid, state.lid, [change])

      {:ok, push_iq_result(state, node, [])}
    else
      node_out =
        Codec.node("disappearing_mode", %{
          "duration" => Integer.to_string(disappearing_seconds(phone))
        })

      {:ok, push_iq_result(state, node, [node_out])}
    end
  end

  ## ── status namespace (status broadcast privacy) ──────────────────────

  def handle_status_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "get"

    cond do
      type == "set" and child["tag"] == "privacy" ->
        lists =
          Codec.children(child)
          |> Enum.filter(&(&1["tag"] == "list"))
          |> Enum.map(fn l ->
            members =
              Codec.children(l)
              |> Enum.filter(&(&1["tag"] in ["user", "contact"]))
              |> Enum.map(fn u -> attr(u, "jid") || "" end)
              |> Enum.reject(&(&1 == ""))

            %{
              "type" => attr(l, "type") || "contacts",
              "default" => attr(l, "default") == "true",
              "list" => members
            }
          end)

        if lists != [] do
          :ok = Store.put(:config, "status_privacy:" <> phone, lists)
        end

        {:ok, push_iq_result(state, node, [])}

      type == "set" and child["tag"] == "status" ->
        # Legacy "About" update: <iq type=set xmlns=status><status>text</status></iq>
        text = text_content(child) || ""
        :ok = set_status(phone, text)
        state = notify_account_sync(state, phone, [text_status_sync_node(text)])
        {:ok, push_iq_result(state, node, [])}

      type == "get" and child["tag"] == "status" ->
        # Legacy per-user About fetch:
        # <iq type=get xmlns=status><status><user jid=…/></status></iq>
        nodes =
          Codec.children(child)
          |> Enum.filter(&(&1["tag"] == "user"))
          |> Enum.map(fn u -> about_user_node(state, u) end)

        {:ok, push_iq_result(state, node, [Codec.node("status", %{}, nodes)])}

      true ->
        list_nodes =
          Enum.map(status_privacy(phone), fn l ->
            users =
              Enum.map(l["list"] || [], fn jid ->
                Codec.node("user", %{"jid" => jid})
              end)

            attrs =
              %{"type" => l["type"] || "contacts"}
              |> then(fn a -> if l["default"], do: Map.put(a, "default", "true"), else: a end)

            Codec.node("list", attrs, users)
          end)

        {:ok, push_iq_result(state, node, [Codec.node("privacy", %{}, list_nodes)])}
    end
  end

  defp text_status_sync_node(text) do
    now = System.system_time(:second)

    Codec.node("text_status", %{
      "action" => "set",
      "text" => text,
      "ephemeral_duration_sec" => "0",
      "last_update_time" => to_string(now)
    })
  end

  defp about_user_node(state, user_node) do
    jid = attr(user_node, "jid") || ""
    phone = phone_part(jid)
    account = if phone != "", do: Accounts.get_account(phone), else: nil

    cond do
      account == nil ->
        Codec.node("user", %{"jid" => jid, "code" => "401"})

      not visible?(account.phone, "status", state.jid) ->
        Codec.node("user", %{"jid" => jid, "code" => "401"})

      true ->
        text = status_text(account.phone) || ""
        Codec.bin_node("user", %{"jid" => jid, "status" => text}, text)
    end
  end

  ## ── push config ──────────────────────────────────────────────────────

  def handle_push_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    type = attr(node, "type") || "get"

    cond do
      type == "get" and child["tag"] == "settings" ->
        config = push_config(phone)

        attrs =
          %{"webserverkey" => "privwa"}
          |> then(fn a ->
            case config do
              %{"key" => key, "value" => value} when is_binary(value) ->
                a |> Map.put("config_key", key) |> Map.put("config_value", value)

              _ ->
                a
            end
          end)

        {:ok, push_iq_result(state, node, [Codec.node("settings", attrs)])}

      type == "set" and child["tag"] == "clear" ->
        :ok = Store.delete(:config, "push_config:" <> phone)
        {:ok, push_iq_result(state, node, [])}

      type == "set" and child["tag"] == "config" ->
        attrs = child["attrs"] || %{}
        :ok = Store.put(:config, "push_config:" <> phone, attrs)
        {:ok, push_iq_result(state, node, [Codec.node("config", attrs)])}

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  ## ── dirty bits ───────────────────────────────────────────────────────

  ## ── Helpers ──────────────────────────────────────────────────────────

  ## ── optoutlist (business opt-out list) ──────────────────────────────

  def handle_optout_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "optoutlist:" <> phone
    stored = Store.get(:config, key) || []
    type = attr(node, "type") || "get"

    if type == "set" and child["tag"] == "item" do
      jid = attr(child, "jid") || ""
      action = attr(child, "action") || "add"
      category = attr(child, "category") || ""

      updated =
        case action do
          a when a in ["add", "block", "opt_out"] ->
            entry = %{"jid" => jid, "action" => action, "category" => category,
              "expiry_at" => attr(child, "expiry_at") || "0"}
            Enum.reject(stored, &(&1["jid"] == jid)) ++ [entry]

          _ ->
            Enum.reject(stored, &(&1["jid"] == jid))
        end

      :ok = Store.put(:config, key, updated)
      dhash = list_dhash(updated)
      items = Enum.map(updated, &optout_item_node/1)

      {:ok,
       push_iq_result(state, node, [
         Codec.node("list", %{"dhash" => dhash}, items)
       ])}
    else
      dhash = list_dhash(stored)
      items = Enum.map(stored, &optout_item_node/1)

      {:ok,
       push_iq_result(state, node, [
         Codec.node("list", %{"dhash" => dhash}, items)
       ])}
    end
  end

  defp optout_item_node(e) do
    Codec.node("item", %{
      "jid" => e["jid"] || "",
      "action" => e["action"] || "add",
      "category" => e["category"] || "",
      "expiry_at" => e["expiry_at"] || "0"
    })
  end

  defp list_dhash(entries) do
    joined = entries |> Enum.map(&(&1["jid"] || "")) |> Enum.sort() |> Enum.join(",")
    <<head::binary-size(6), _::binary>> = :crypto.hash(:sha256, joined)
    "2:" <> Base.encode64(head, padding: false)
  end

  defp privacy_token_for(phone) do
    key = "privacy_token:" <> to_string(phone)

    case Store.get(:config, key) do
      bin when is_binary(bin) ->
        Base.decode64!(bin)

      _ ->
        token = :crypto.strong_rand_bytes(32)
        :ok = Store.put(:config, key, Base.encode64(token))
        token
    end
  end

  # Push a `<notification type="mex">` update (username changes, ...) to the
  # account's own other devices and to all other accounts' devices.
  def notify_mex(state, phone, op_name, data) do
    update = %{
      "tag" => "update",
      "attrs" => %{"op_name" => op_name},
      "content" => JSON.encode!(%{"data" => data})
    }

    own_pn = Accounts.phone_jid(phone)
    lid = case Accounts.get_account(phone) do
      %{lid_user: lid_user} -> Integer.to_string(lid_user) <> "@lid"
      _ -> nil
    end

    state = notify_own_devices(state, phone, "mex", [update], own_pn)
    notify_other_accounts(state, phone, "mex", own_pn, lid, [update])
  end

  # Push a notification of `type` to every device of every OTHER account.
  def notify_other_accounts(state, phone, type, from_jid, sender_lid, children) do
    now = Integer.to_string(System.system_time(:second))
    lid_attr = if is_binary(sender_lid) and sender_lid != "", do: strip_device(sender_lid), else: nil

    Accounts.list_accounts()
    |> Enum.reject(&(&1.phone == to_string(phone)))
    |> Enum.flat_map(fn account -> Enum.map(account.devices || [], & &1["jid"]) end)
    |> Enum.uniq()
    |> Enum.reduce(state, fn dev_jid, acc ->
      attrs =
        %{
          "id" => "nt-" <> random_suffix(),
          "type" => type,
          "from" => from_jid,
          "to" => dev_jid,
          "t" => now
        }
        |> maybe_attr("sender_lid", lid_attr)

      notif = %{"tag" => "notification", "attrs" => attrs, "children" => children}

      {:ok, acc} = deliver_one(acc, notif, dev_jid)
      acc
    end)
  end

  def notify_account_sync(state, phone, children) do
    notify_own_devices(state, phone, "account_sync", children, nil)
  end

  # Push a notification of `type` to the account's other devices. `from` is
  # the sender JID (own PN when nil, like account_sync).
  def notify_own_devices(state, phone, type, children, from) do
    case Accounts.get_account(phone) do
      nil ->
        state

      account ->
        now = Integer.to_string(System.system_time(:second))
        own_pn = Accounts.phone_jid(phone)

        Enum.reduce(account.devices || %{}, state, fn {idx, _device}, acc ->
          dev = Accounts.device_jid(phone, idx)

          if dev == state.jid do
            acc
          else
            notif =
              Codec.node(
                "notification",
                %{
                  "id" => "as-" <> random_suffix(),
                  "type" => type,
                  "from" => from || own_pn,
                  "to" => dev,
                  "t" => now
                },
                children
              )

            {:ok, acc} = deliver_one(acc, notif, dev)
            acc
          end
        end)
    end
  end
end
