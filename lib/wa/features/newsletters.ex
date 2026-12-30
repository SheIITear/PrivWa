defmodule WA.Features.Newsletters do
  @moduledoc """
  Simulated WhatsApp channels (`<id>@newsletter`).

  A channel has an owner, a name/description and an explicit subscriber list.
  Subscription is managed through the channel IQs (MEX `follow`/`unfollow`/
  `create` and the legacy `newsletter` namespace) and is what drives channel
  fan-out: a channel message is only delivered to devices of subscribed
  accounts (never to every account on the server).

  All data lives in the DETS table `:newsletters` via `WA.Core.Store`; nothing here
  touches message payloads (fan-out only copies the already-encrypted
  per-device ciphertexts).
  """

  alias WA.Codec

  alias WA.Features.Groups

  alias WA.Core.Ids

  alias WA.Core.Store
  @table :newsletters

  def get(jid) when is_binary(jid), do: Store.get(@table, jid)
  def get(_), do: nil

  def list_all do
    Store.all(@table) |> Enum.map(fn {_jid, n} -> n end)
  end

  @doc "Create a channel owned by `owner_jid` (the owner is subscribed)."
  def create(owner_jid, name, description \\ "") do
    id = Ids.gen_group_id()
    create_with_jid(owner_jid, id <> "@newsletter", name, description)
  end

  @doc "Create (or fetch) a channel with a specific JID."
  def ensure(owner_jid, jid, name \\ nil) do
    case get(jid) do
      nil ->
        base = jid |> String.split("@", parts: 2) |> hd()
        create_with_jid(owner_jid, jid, name || "Channel " <> base, "")

      newsletter ->
        newsletter
    end
  end

  def create_with_jid(owner_jid, jid, name, description) do
    owner = Groups.canonical_user(owner_jid)
    now = System.system_time(:second)
    id = jid |> String.split("@", parts: 2) |> hd()

    newsletter = %{
      "jid" => jid,
      "id" => id,
      "name" => to_string(name || ""),
      "description" => to_string(description || ""),
      "owner" => owner,
      "subscribers" => [owner],
      "muted" => [],
      "invite" => random_code(),
      "created_at" => now,
      "updated_at" => now
    }

    :ok = Store.put(@table, jid, newsletter)
    newsletter
  end

  def subscribe(newsletter_jid, user_jid) do
    user = Groups.canonical_user(user_jid)

    update(newsletter_jid, fn n ->
      subs = n["subscribers"] || []
      if user in subs, do: n, else: Map.put(n, "subscribers", subs ++ [user])
    end)
  end

  def unsubscribe(newsletter_jid, user_jid) do
    user = Groups.canonical_user(user_jid)

    update(newsletter_jid, fn n ->
      Map.put(n, "subscribers", Enum.reject(n["subscribers"] || [], &(&1 == user)))
    end)
  end

  def subscribed?(newsletter, user_jid) do
    user = Groups.canonical_user(user_jid)
    user in (newsletter["subscribers"] || [])
  end

  def set_muted(newsletter_jid, user_jid, muted?) do
    user = Groups.canonical_user(user_jid)

    update(newsletter_jid, fn n ->
      muted = n["muted"] || []

      muted =
        if muted?,
          do: Enum.uniq([user | muted]),
          else: Enum.reject(muted, &(&1 == user))

      Map.put(n, "muted", muted)
    end)
  end

  def muted?(newsletter, user_jid) do
    Groups.canonical_user(user_jid) in (newsletter["muted"] || [])
  end

  def list_for(user_jid) do
    user = Groups.canonical_user(user_jid)
    Enum.filter(list_all(), &(user in (&1["subscribers"] || [])))
  end

  def find_by_invite(code) do
    Enum.find(list_all(), &(&1["invite"] == code))
  end

  @doc "Device JIDs (PN device form) of every subscribed account."
  def subscriber_device_jids(newsletter) do
    (newsletter["subscribers"] || [])
    |> Enum.flat_map(&Groups.device_jids_for_user/1)
    |> Enum.uniq()
  end

  def metadata(newsletter, viewer_jid \\ nil) do
    now_us = Integer.to_string((newsletter["created_at"] || 0) * 1_000_000)
    owner? = viewer_jid != nil and Groups.canonical_user(viewer_jid) == newsletter["owner"]

    base = %{
      "id" => newsletter["jid"],
      "state" => %{"type" => "active"},
      "thread_metadata" => %{
        "creation_time" => Integer.to_string(newsletter["created_at"] || 0),
        "invite" => newsletter["invite"] || "",
        "name" => %{"text" => newsletter["name"] || "", "id" => newsletter["id"], "update_time" => now_us},
        "description" => %{
          "text" => newsletter["description"] || "",
          "id" => newsletter["id"],
          "update_time" => now_us
        },
        "subscribers_count" => Integer.to_string(length(newsletter["subscribers"] || [])),
        "verification" => "unverified",
        "pinned_messages" => newsletter["pinned_messages"] || [],
        "settings" => %{"reaction_codes" => %{"value" => ""}}
      }
    }

    base =
      case newsletter["picture"] do
        %{} = pic ->
          Map.put(base, "picture", %{
            "id" => pic["id"] || "",
            "direct_path" => pic["direct_path"] || "",
            "type" => pic["type"] || "image"
          })

        _ ->
          base
      end

    if viewer_jid do
      muted? = muted?(newsletter, viewer_jid)
      role = if owner?, do: "owner", else: "subscriber"

      Map.put(base, "viewer_metadata", %{
        "mute" => if(muted?, do: "on", else: "off"),
        "role" => role
      })
    else
      base
    end
  end

  ## ── Channel message history ──────────────────────────────────────────

  @doc "Store a channel message stanza; returns the stored entry with server_id."
  def store_message(jid, attrs, children) do
    entry_for = fn next_id ->
      %{
        "server_id" => next_id,
        "id" => attrs["id"] || "",
        "type" => attrs["type"] || "text",
        "t" => attrs["t"] || Integer.to_string(System.system_time(:second)),
        "children" => children || [],
        "views" => 0,
        "reactions" => %{},
        "forwards" => 0
      }
    end

    updated =
      update(jid, fn n ->
        next_id = n["next_server_id"] || 1
        entry = entry_for.(next_id)
        messages = (n["messages"] || []) ++ [entry]
        n |> Map.put("messages", messages) |> Map.put("next_server_id", next_id + 1)
      end)

    case updated do
      nil -> nil
      n -> List.last(n["messages"])
    end
  end

  def messages(jid) do
    case get(jid) do
      nil -> []
      n -> n["messages"] || []
    end
  end

  def find_message(jid, server_id) do
    sid = to_string(server_id)
    Enum.find(messages(jid), fn m -> to_string(m["server_id"]) == sid end)
  end

  def mark_viewed(jid, server_ids) do
    ids = MapSet.new(Enum.map(server_ids, &to_string/1))

    update(jid, fn n ->
      msgs =
        (n["messages"] || [])
        |> Enum.map(fn m ->
          if MapSet.member?(ids, to_string(m["server_id"])) do
            Map.put(m, "views", (m["views"] || 0) + 1)
          else
            m
          end
        end)

      Map.put(n, "messages", msgs)
    end)
  end

  def react(jid, server_id, code) do
    sid = to_string(server_id)

    update(jid, fn n ->
      msgs =
        (n["messages"] || [])
        |> Enum.map(fn m ->
          if to_string(m["server_id"]) == sid do
            reactions = m["reactions"] || %{}

            reactions =
              if is_binary(code) and code != "" do
                Map.update(reactions, code, 1, &(&1 + 1))
              else
                case Enum.find(reactions, fn {_k, v} -> v > 0 end) do
                  nil -> reactions
                  {k, v} -> if v <= 1, do: Map.delete(reactions, k), else: Map.put(reactions, k, v - 1)
                end
              end

            Map.put(m, "reactions", reactions)
          else
            m
          end
        end)

      Map.put(n, "messages", msgs)
    end)
  end

  def set_owner(jid, user_jid) do
    user = Groups.canonical_user(user_jid)

    update(jid, fn n ->
      subs = n["subscribers"] || []

      n
      |> Map.put("owner", user)
      |> Map.put("admins", Enum.uniq([user | n["admins"] || []]))
      |> Map.put("subscribers", if(user in subs, do: subs, else: subs ++ [user]))
    end)
  end

  def add_admin(jid, user_jid) do
    user = Groups.canonical_user(user_jid)
    update(jid, fn n -> Map.put(n, "admins", Enum.uniq([user | n["admins"] || []])) end)
  end

  def demote_admin(jid, user_jid) do
    user = Groups.canonical_user(user_jid)

    update(jid, fn n ->
      if n["owner"] == user do
        n
      else
        Map.put(n, "admins", Enum.reject(n["admins"] || [], &(&1 == user)))
      end
    end)
  end

  def add_admin_invite(jid, user_jid) do
    user = Groups.canonical_user(user_jid)
    update(jid, fn n -> Map.put(n, "admin_invites", Enum.uniq([user | n["admin_invites"] || []])) end)
  end

  def revoke_admin_invite(jid, user_jid) do
    user = Groups.canonical_user(user_jid)
    update(jid, fn n -> Map.put(n, "admin_invites", Enum.reject(n["admin_invites"] || [], &(&1 == user))) end)
  end

  def accept_admin_invite(jid, user_jid) do
    user = Groups.canonical_user(user_jid)

    update(jid, fn n ->
      invites = Enum.reject(n["admin_invites"] || [], &(&1 == user))

      n
      |> Map.put("admin_invites", invites)
      |> Map.put("admins", Enum.uniq([user | n["admins"] || []]))
    end)
  end

  def set_picture(jid, picture) when picture in [nil, ""] do
    update(jid, fn n -> Map.put(n, "picture", nil) end)
  end

  def set_picture(jid, b64) when is_binary(b64) do
    bytes =
      case Base.decode64(String.trim(b64)) do
        {:ok, bin} -> bin
        :error -> b64
      end

    id = "nlpic-" <> Base.encode16(:crypto.hash(:sha256, bytes) |> binary_part(0, 8), case: :lower)
    path = "/mms/newsletter/" <> id
    _ = WA.Features.Media.put(path, bytes, %{"type" => "newsletter"})
    picture = %{"id" => id, "direct_path" => path, "type" => "image"}
    update(jid, fn n -> Map.put(n, "picture", picture) end)
  end

  def update_pins(jid, ids, mode) when mode in [:pin, :unpin] do
    update(jid, fn n ->
      now = System.system_time(:second)
      pinned = n["pinned_messages"] || []

      pinned =
        case mode do
          :pin ->
            entries =
              Enum.map(ids, fn id ->
                %{"message_id" => to_string(id), "expiry_ts" => now + 7 * 24 * 3600}
              end)

            Enum.uniq_by(pinned ++ entries, & &1["message_id"])

          :unpin ->
            idset = MapSet.new(Enum.map(ids, &to_string/1))
            Enum.reject(pinned, &MapSet.member?(idset, to_string(&1["message_id"])))
        end

      Map.put(n, "pinned_messages", pinned)
    end)
  end

  def delete(jid) do
    Store.delete(@table, jid)
  end

  def update_metadata(jid, fields) when is_map(fields) do
    update(jid, fn n -> Map.merge(n, fields) end)
  end

  @doc "Wire `<message>` node for a stored channel message (with observation counters)."
  def message_node(entry) do
    attrs = %{
      "id" => entry["id"] || "",
      "type" => entry["type"] || "text",
      "t" => entry["t"] || "0",
      "server_id" => Integer.to_string(entry["server_id"] || 0)
    }

    base_children = entry["children"] || []

    counters =
      [
        Codec.node("views_count", %{
          "type" => "view",
          "count" => Integer.to_string(entry["views"] || 0)
        })
      ] ++
        case entry["reactions"] || %{} do
          reactions when map_size(reactions) > 0 ->
            items =
              Enum.map(reactions, fn {code, count} ->
                Codec.node("reaction", %{
                  "code" => code,
                  "count" => Integer.to_string(count)
                })
              end)

            [Codec.node("reactions", %{}, items)]

          _ ->
            []
        end

    Codec.node("message", attrs, base_children ++ counters)
  end

  defp update(jid, fun) do
    case get(jid) do
      nil ->
        nil

      newsletter ->
        updated = fun.(newsletter) |> Map.put("updated_at", System.system_time(:second))
        :ok = Store.put(@table, jid, updated)
        updated
    end
  end

  defp random_code do
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _ <- 1..22, into: "", do: String.at(alphabet, :rand.uniform(String.length(alphabet)) - 1)
  end
end
