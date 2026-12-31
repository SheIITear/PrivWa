defmodule WA.Features.Groups do
  @moduledoc """
  Simulated WhatsApp groups (`<id>@g.us`).

  Each group stores its metadata (subject, description, flags, invite code) and
  the participant list. Participants are canonicalised to phone-number user
  JIDs (`<phone>@s.whatsapp.net`) with the account's LID user JID alongside,
  matching how the server addresses users elsewhere (device fan-out happens at
  delivery time via `WA.Core.Accounts`).

  Reads are served lock-free from an ETS mirror (`:wa_groups_cache`) so stanza
  routing and group IQs never round-trip through the GenServer; mutations are
  serialized through the GenServer and persisted in the `:groups` DETS table.

  Group ids carry a Luhn check digit (`WA.Core.Ids`): malformed/unknown group JIDs
  are rejected in O(1) before touching the cache. Per-group fan-out device
  lists are cached in `:wa_group_devices` and invalidated by the group version
  or the global account/device version.
  """

  use GenServer
  require Logger

  alias WA.Core.Accounts

  alias WA.Core.Ids

  alias WA.Core.Store
  @cache :wa_groups_cache
  @device_cache :wa_group_devices
  @versions :wa_cache_versions

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  ## ── Public API ─────────────────────────────────────────────────────────

  @doc "Create a group owned by `creator_jid` (device or user JID) with the given participants."
  def create(creator_jid, subject, participant_jids, opts \\ %{}) do
    GenServer.call(__MODULE__, {:create, creator_jid, subject, participant_jids, opts})
  end

  @doc "Look up a group by JID (Luhn-validated ETS read; nil for unknown/invalid JIDs)."
  def get(group_jid) when is_binary(group_jid) do
    if Ids.valid_group_jid?(group_jid) do
      :ets.lookup_element(@cache, group_jid, 2, nil)
    else
      nil
    end
  end

  def get(_), do: nil

  @doc "Groups the given user (device or user JID) is a participant of."
  def list_for(user_jid) do
    canonical = normalize_local(user_jid)

    :ets.foldl(
      fn {_jid, group}, acc ->
        if Enum.any?(group["participants"] || [], &(&1["jid"] == canonical)), do: [group | acc], else: acc
      end,
      [],
      @cache
    )
  end

  @doc "Delete a stored group (admin/cleanup helper)."
  def delete(group_jid) when is_binary(group_jid) do
    GenServer.call(__MODULE__, {:delete, group_jid})
  end

  @doc "Apply `fun` to the stored group and persist the result."
  def update(group_jid, fun) when is_function(fun, 1) do
    GenServer.call(__MODULE__, {:update, group_jid, fun})
  end

  def find_by_invite(code), do: GenServer.call(__MODULE__, {:find_by_invite, code})

  @doc "Canonical phone-number user JID (`<phone>@s.whatsapp.net`) for any user/device JID."
  def canonical_user(jid) when is_binary(jid), do: normalize_local(jid)

  def count, do: :ets.info(@cache, :size)

  @doc "Linked child groups (communities) of a parent group, as stored groups."
  def linked_children(group) do
    (group["linked_groups"] || [])
    |> Enum.map(&get/1)
    |> Enum.reject(&is_nil/1)
  end

  @doc "All participant records of a group and its linked child groups, deduplicated."
  def linked_participants(group) do
    ([group] ++ linked_children(group))
    |> Enum.flat_map(&(&1["participants"] || []))
    |> Enum.uniq_by(& &1["jid"])
  end

  @doc "All groups (ETS read)."
  def list_all do
    :ets.foldl(fn {_jid, group}, acc -> [group | acc] end, [], @cache)
  end

  def member?(group, user_jid), do: participant(group, user_jid) != nil

  def admin?(group, user_jid) do
    case participant(group, user_jid) do
      %{"role" => role} when role in ["admin", "superadmin"] -> true
      _ -> false
    end
  end

  @doc "The participant record for `user_jid`, or nil."
  def participant(group, user_jid) do
    canonical = normalize_local(user_jid)

    Enum.find(group["participants"] || [], fn p ->
      p["jid"] == canonical or (p["lid"] != nil and lid_user(p["lid"]) == user_part(user_jid) and WA.Core.JID.lid?(user_jid))
    end)
  end

  @doc "All member phone-number user JIDs."
  def member_jids(group), do: Enum.map(group["participants"] || [], & &1["jid"])

  @doc """
  Every device (phone-number device JID) of every member of the group — the
  fan-out targets for group stanzas. Cached per group and invalidated when the
  group changes or any account gains a device.
  """
  def member_device_jids(group) do
    gid = group["jid"]
    gv = group["version"] || 0
    av = accounts_version()

    case :ets.lookup(@device_cache, gid) do
      [{^gid, {^gv, ^av, devices}}] ->
        devices

      _ ->
        devices =
          group
          |> member_jids()
          |> Enum.flat_map(&device_jids_for_user/1)
          |> Enum.uniq()

        :ets.insert(@device_cache, {gid, {gv, av, devices}})
        devices
    end
  end

  @doc "Phone-number device JIDs of one user (empty when the account has no devices)."
  def device_jids_for_user(user_jid) do
    phone = phone_of(normalize_local(user_jid))

    case Accounts.get_account(phone) do
      nil ->
        []

      account ->
        for {idx, _d} <- Enum.sort(account.devices) do
          Accounts.device_jid(phone, idx)
        end
    end
  end

  ## ── GenServer ──────────────────────────────────────────────────────────

  @impl true
  def init(:ok) do
    if :ets.whereis(@cache) == :undefined do
      :ets.new(@cache, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    if :ets.whereis(@device_cache) == :undefined do
      :ets.new(@device_cache, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    if :ets.whereis(@versions) == :undefined do
      :ets.new(@versions, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
    end

    unless :ets.member(@versions, :accounts) do
      :ets.insert(@versions, {:accounts, 0})
    end

    groups =
      Store.all(:groups)
      |> Enum.into(%{}, fn {jid, group} -> {jid, group} end)

    Enum.each(groups, fn {jid, group} ->
      :ets.insert(@cache, {jid, Map.put_new(group, "version", 1)})
    end)

    {:ok, %{groups: groups}}
  end

  @impl true
  def handle_call({:get, group_jid}, _from, state) do
    {:reply, Map.get(state.groups, group_jid), state}
  end

  def handle_call({:list_for, user_jid}, _from, state) do
    canonical = normalize_local(user_jid)

    list =
      state.groups
      |> Map.values()
      |> Enum.filter(fn g -> Enum.any?(g["participants"] || [], &(&1["jid"] == canonical)) end)

    {:reply, list, state}
  end

  def handle_call({:canonical, jid}, _from, state) do
    {:reply, normalize_local(jid), state}
  end

  def handle_call({:find_by_invite, code}, _from, state) do
    found = Enum.find_value(state.groups, fn {_jid, g} -> if g["invite_code"] == code, do: g, else: nil end)
    {:reply, found, state}
  end

  def handle_call({:create, creator_jid, subject, participant_jids, opts}, _from, state) do
    now = System.system_time(:second)
    creator = normalize_local(creator_jid)

    participants =
      [creator | Enum.map(participant_jids, &normalize_local/1)]
      |> Enum.reject(&(&1 == ""))
      |> Enum.uniq()
      |> Enum.map(fn jid ->
        role = if jid == creator, do: "superadmin", else: nil
        participant_entry(jid, role)
      end)

    group = %{
      "id" => new_group_id(state),
      "subject" => to_string(subject || ""),
      "subject_time" => now,
      "subject_owner" => creator,
      "description" => to_string(opts[:description] || ""),
      "description_id" => opts[:description_id] || random_id("desc"),
      "description_time" => now,
      "description_owner" => creator,
      "locked" => !!opts[:locked],
      "announce" => !!opts[:announce],
      "ephemeral" => opts[:ephemeral] || 0,
      "member_add_mode" => opts[:member_add_mode] || "all_member_add",
      "join_approval" => !!opts[:join_approval],
      "creator" => creator,
      "creation" => now,
      "invite_code" => random_invite_code(),
      "addressing_mode" => opts[:addressing_mode] || "pn",
      "is_parent" => !!opts[:is_parent],
      "default_membership_approval_mode" => opts[:default_membership_approval_mode] || "request_required",
      "linked_parent" => opts[:linked_parent],
      "linked_groups" => [],
      "default_sub_group" => false,
      "picture_id" => nil,
      "version" => 1,
      "participants" => participants
    }

    group = Map.put(group, "jid", group["id"] <> "@g.us")
    :ok = Store.put(:groups, group["jid"], group)
    :ets.insert(@cache, {group["jid"], group})
    :ets.delete(@device_cache, group["jid"])

    Logger.info("Groups: created #{group["jid"]} by #{creator} subject=#{inspect(group["subject"])} participants=#{length(participants)}")
    {:reply, {:ok, group}, put_in(state, [:groups, group["jid"]], group)}
  end

  def handle_call({:update, group_jid, fun}, _from, state) do
    case Map.fetch(state.groups, group_jid) do
      :error ->
        {:reply, {:error, :not_found}, state}

      {:ok, group} ->
        updated = fun.(group) |> Map.put("version", (group["version"] || 0) + 1)
        :ok = Store.put(:groups, group_jid, updated)
        :ets.insert(@cache, {group_jid, updated})
        :ets.delete(@device_cache, group_jid)
        {:reply, {:ok, updated}, put_in(state, [:groups, group_jid], updated)}
    end
  end

  def handle_call({:delete, group_jid}, _from, state) do
    case Map.pop(state.groups, group_jid) do
      {nil, _} ->
        {:reply, {:error, :not_found}, state}

      {_group, rest} ->
        :ok = Store.delete(:groups, group_jid)
        :ets.delete(@cache, group_jid)
        :ets.delete(@device_cache, group_jid)
        Logger.info("Groups: deleted #{group_jid}")
        {:reply, :ok, put_in(state, [:groups], rest)}
    end
  end

  ## ── Participant helpers ────────────────────────────────────────────────

  @doc "Participant record (`jid`, `lid`, `role`) for a canonical user JID."
  def participant_entry(jid, role \\ nil) do
    canonical = normalize_local(jid)

    lid =
      case Accounts.get_account(phone_of(canonical)) do
        nil -> nil
        account -> Integer.to_string(account.lid_user) <> "@lid"
      end

    %{"jid" => canonical, "lid" => lid, "role" => role}
  end

  # Device/user JID → canonical phone-number user JID.
  defp normalize_local(jid) do
    jid = to_string(jid)

    cond do
      jid == "" ->
        ""

      WA.Core.JID.lid?(jid) ->
        # get_account_by_lid Luhn-validates the LID user before any lookup.
        case Accounts.get_account_by_lid(user_part(jid)) do
          nil -> jid
          account -> Accounts.phone_jid(account.phone)
        end

      WA.Core.JID.pn?(jid) or String.ends_with?(jid, "@c.us") ->
        user = user_part(jid)

        case Accounts.get_account(user) do
          nil -> Accounts.phone_jid(user)
          account -> Accounts.phone_jid(account.phone)
        end

      true ->
        Accounts.phone_jid(jid)
    end
  end

  defp user_part(jid), do: jid |> String.split("@", parts: 2) |> hd() |> String.split(":", parts: 2) |> hd()

  defp phone_of(canonical_jid), do: user_part(canonical_jid)

  defp lid_user(lid_jid), do: lid_jid |> String.split("@", parts: 2) |> hd()

  defp accounts_version do
    case :ets.lookup(@versions, :accounts) do
      [{:accounts, v}] -> v
      _ -> 0
    end
  end

  defp new_group_id(state) do
    candidate = Ids.gen_group_id()

    if Map.has_key?(state.groups, candidate <> "@g.us") do
      new_group_id(state)
    else
      candidate
    end
  end

  defp random_invite_code do
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _ <- 1..22, into: "", do: String.at(alphabet, :rand.uniform(String.length(alphabet)) - 1)
  end

  defp random_id(prefix), do: prefix <> "-" <> Integer.to_string(System.unique_integer([:positive]))
end
