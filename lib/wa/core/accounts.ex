defmodule WA.Core.Accounts do
  @moduledoc """
  Simulated primary phone accounts.

  One account per phone number. The account plays the role of the primary
  phone (`:0` device): it owns the account identity key that signs companion
  device identities, and a LID namespace. The primary itself never connects.

  Companion devices are numbered from `:1` upward; the LID mirrors the same
  device index. All mutations are serialized through this GenServer.
  """

  use GenServer
  require Logger
  alias WA.Codec
  alias WA.Noise
  alias WA.Core.Store
  @server_domain "s.whatsapp.net"
  @lid_domain "lid"

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  ## ── Public API ────────────────────────────────────────────────────────

  @doc "Return the account for a phone number, creating it on first use."
  def ensure_account(phone), do: GenServer.call(__MODULE__, {:ensure_account, phone})

  @doc "Allocate the next companion device index (`:1`, `:2`, …) for a phone number."
  def allocate_device(phone, info),
    do: GenServer.call(__MODULE__, {:allocate_device, phone, info})

  @doc "Remove a companion device (management/test helper)."
  def remove_device(jid), do: GenServer.call(__MODULE__, {:remove_device, jid})

  @doc "Delete an account together with its devices and per-account state (cleanup helper)."
  def remove_account(phone), do: GenServer.call(__MODULE__, {:remove_account, phone})

  def ensure_primary_device(phone, info \\ %{}) when is_binary(phone) do
    GenServer.call(__MODULE__, {:ensure_primary_device, phone, info})
  end

  def register_primary_device(phone, info) when is_binary(phone) do
    GenServer.call(__MODULE__, {:register_primary_device, phone, info})
  end

  @doc "Resolve a login ClientPayload (username may be a phone user or LID user)."
  def lookup_login(username, device_index),
    do: GenServer.call(__MODULE__, {:lookup_login, username, device_index})

  @accounts_cache :wa_accounts_cache

  @doc "Look up an account by phone number (ETS cache, no GenServer round-trip)."
  def get_account(phone) when is_binary(phone) do
    :ets.lookup_element(@accounts_cache, {:phone, phone}, 2, nil)
  end

  def get_account(_), do: nil

  @doc """
  Resolve an account by its numeric LID user (string or integer).

  The LID is Luhn-validated first, so unknown/malformed LIDs are rejected in
  O(1) without touching the account table.
  """
  def get_account_by_lid(lid_user) do
    lid_str = to_string(lid_user)

    if WA.Core.Ids.valid_lid_user?(lid_str) do
      :ets.lookup_element(@accounts_cache, {:lid, lid_str}, 2, nil)
    else
      nil
    end
  end

  @doc "All accounts (public summaries), read lock-free from the ETS mirror."
  def list_accounts do
    :ets.match_object(@accounts_cache, {{:phone, :_}, :_})
    |> Enum.map(fn {{:phone, phone}, account} -> %{summarize(account) | phone: phone} end)
    |> Enum.uniq_by(& &1.phone)
  end

  def account_summary(account), do: summarize(account)

  @doc "Persist the server-issued ADVSignedDeviceIdentity (details + account sig + account sig key)."
  def put_device_signed_identity(jid, signed),
    do: GenServer.call(__MODULE__, {:put_signed_identity, jid, signed})

  def put_device_identity_pub(jid, identity_pub_b64)
      when is_binary(jid) and is_binary(identity_pub_b64) do
    GenServer.call(__MODULE__, {:put_device_identity_pub, jid, identity_pub_b64})
  end

  def verify_device_noise_key(jid, noise_pub_b64)
      when is_binary(jid) and is_binary(noise_pub_b64) do
    GenServer.call(__MODULE__, {:verify_device_noise_key, jid, noise_pub_b64})
  end

  @doc """
  Complete verification for a legacy device whose stored `noise_pub` was empty
  but whose `identity_pub` is known: bind the Noise static key only if the
  device's uploaded Signal identity key matches the stored one.
  """
  def bind_noise_after_identity(jid, noise_pub_b64, identity_pub_b64)
      when is_binary(jid) and is_binary(noise_pub_b64) and is_binary(identity_pub_b64) do
    GenServer.call(__MODULE__, {:bind_noise_after_identity, jid, noise_pub_b64, identity_pub_b64})
  end

  @doc """
  Record the companion's `<pair-device-sign><device-identity>` (details,
  accountSignature, deviceSignature) and merge it with the server-issued
  accountSignatureKey into the full ADVSignedDeviceIdentity served inside
  prekey bundles.
  """
  def put_device_signature(jid, signed_payload),
    do: GenServer.call(__MODULE__, {:put_device_signature, jid, signed_payload})

  @doc """
  Build the `ADVSignedDeviceIdentityHMAC` container sent inside
  `<pair-success><device-identity>`.

  Returns `{container, signed}` where `signed` is the ADVSignedDeviceIdentity
  (details, accountSignatureKey, accountSignature) that the HMAC wraps.

  * details inner: ADVDeviceIdentity (E2EE account/device types)
  * accountSignature: XEdDSA by the account identity key over
    `[6,0] ++ details ++ companion_identity_pub`
  * hmac: HMAC-SHA256(adv_secret, signed_details) — no prefix for E2EE
  """
  def issue_device_identity(account, companion_identity_pub, adv_secret) do
    now = System.system_time(:second)

    {:ok, details} =
      Codec.encode_proto("ADVDeviceIdentity", %{
        # ADVDeviceIdentity.rawId is UINT32 (NOT the 64-bit LID user).
        "rawId" => varint(:rand.uniform(4_294_967_000)),
        "timestamp" => varint(now),
        "keyIndex" => varint(0),
        "accountType" => varint(0),
        "deviceType" => varint(0)
      })

    account_signature =
      WA.Core.Crypto.sign_xeddsa!(
        account.identity.private,
        <<6, 0>> <> details <> companion_identity_pub
      )

    {:ok, signed} =
      Codec.encode_proto("ADVSignedDeviceIdentity", %{
        "details" => bytes(details),
        "accountSignatureKey" => bytes(account.identity.public),
        "accountSignature" => bytes(account_signature)
      })

    hmac = :crypto.mac(:hmac, :sha256, adv_secret, signed)

    {:ok, container} =
      Codec.encode_proto("ADVSignedDeviceIdentityHMAC", %{
        "details" => bytes(signed),
        "hmac" => bytes(hmac),
        "accountType" => varint(0)
      })

    {container, signed}
  end

  def phone_jid(phone), do: phone <> "@" <> @server_domain

  # Device 0 is the primary phone: its JID is the bare user JID (no ":0").
  def device_jid(phone, 0), do: phone <> "@" <> @server_domain

  def device_jid(phone, index),
    do: phone <> ":" <> Integer.to_string(index) <> "@" <> @server_domain

  def lid_jid(lid_user, 0), do: Integer.to_string(lid_user) <> "@" <> @lid_domain

  def lid_jid(lid_user, index),
    do: Integer.to_string(lid_user) <> ":" <> Integer.to_string(index) <> "@" <> @lid_domain

  ## ── GenServer ─────────────────────────────────────────────────────────

  @impl true
  def init(:ok) do
    # Load existing accounts from DETS into memory; all writes go through
    # WA.Core.Store so they survive restarts. An ETS mirror serves the hot read paths
    # (routing, prekey lookup, usync, groups) without GenServer round-trips.
    if :ets.whereis(@accounts_cache) == :undefined do
      :ets.new(@accounts_cache, [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true,
        decentralized_counters: true
      ])
    end

    accounts =
      Store.all(:accounts)
      |> Enum.into(%{}, fn {phone, account} -> {phone, account} end)

    Enum.each(accounts, fn {_phone, account} -> cache_account(account) end)
    {:ok, %{accounts: accounts}}
  end

  @doc "Mirror an account into the ETS read cache (public for device management)."
  def cache_account(account) do
    :ets.insert(@accounts_cache, {{:phone, account.phone}, account})
    :ets.insert(@accounts_cache, {{:lid, Integer.to_string(account.lid_user)}, account})
    :ok
  end

  # Global device-membership version (used by WA.Features.Groups to invalidate cached
  # per-group fan-out device lists when an account gains a device).
  def bump_accounts_version do
    if :ets.whereis(:wa_cache_versions) == :undefined do
      :ets.new(:wa_cache_versions, [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true,
        decentralized_counters: true
      ])
    end

    :ets.update_counter(:wa_cache_versions, :accounts, 1, {:accounts, 0})
    :ok
  end

  @impl true
  def handle_call({:ensure_account, phone}, _from, state) do
    case Map.fetch(state.accounts, phone) do
      {:ok, account} ->
        {:reply, account, state}

      :error ->
        account = new_account(phone)
        :ok = Store.put(:accounts, phone, account)
        cache_account(account)
        {:reply, account, put_in(state, [:accounts, phone], account)}
    end
  end

  def handle_call({:ensure_primary_device, phone, info}, _from, state) do
    {account, state} =
      case Map.fetch(state.accounts, phone) do
        {:ok, account} ->
          {account, state}

        :error ->
          account = new_account(phone)
          :ok = Store.put(:accounts, phone, account)
          {account, put_in(state, [:accounts, phone], account)}
      end

    case Map.get(account.devices, 0) do
      nil ->
        device = %{
          "index" => 0,
          "jid" => device_jid(phone, 0),
          "lid" => lid_jid(account.lid_user, 0),
          "phone" => phone,
          "noise_pub" => b64(info[:noise_pub] || <<>>),
          "identity_pub" => b64(info[:identity_pub] || <<>>),
          "platform" => info[:platform] || "android",
          "primary" => true,
          "provisional" => true,
          "paired_at" => System.system_time(:second)
        }

        account = put_in(account.devices[0], device)
        :ok = Store.put(:accounts, phone, account)
        :ok = Store.put(:devices, device["jid"], device)
        cache_account(account)
        bump_accounts_version()
        {:reply, {:ok, device}, put_in(state, [:accounts, phone], account)}

      device ->
        {:reply, {:ok, device}, state}
    end
  end

  def handle_call({:register_primary_device, phone, info}, _from, state) do
    {account, state} =
      case Map.fetch(state.accounts, phone) do
        {:ok, account} ->
          {account, state}

        :error ->
          account = new_account(phone)
          :ok = Store.put(:accounts, phone, account)
          {account, put_in(state, [:accounts, phone], account)}
      end

    existing = Map.get(account.devices, 0)
    new_identity = b64(info[:identity_pub] || <<>>)
    new_noise = b64(info[:noise_pub] || <<>>)

    conflict? =
      case existing do
        nil ->
          false

        d ->
          old_identity = d["identity_pub"] || ""
          old_noise = d["noise_pub"] || ""

          (old_identity != "" and new_identity != "" and old_identity != new_identity) or
            (old_noise != "" and new_noise != "" and old_noise != new_noise)
      end

    if conflict? do
      # A number that already has a primary device cannot be claimed by a
      # different primary identity.
      Logger.warning(
        "Accounts: refused registration of #{phone}: number already has a different primary"
      )

      {:reply, {:error, :number_in_use}, state}
    else
      same_primary? =
        case existing do
          nil ->
            false

          d ->
            old_identity = d["identity_pub"] || ""
            old_noise = d["noise_pub"] || ""

            old_identity != "" and old_identity == new_identity and
              (old_noise == "" or old_noise == new_noise)
        end

      if same_primary? do
        # Same primary re-registering: keep devices/companions intact.
        device =
          Map.put(existing, "platform", info[:platform] || existing["platform"] || "android")

        device = if new_noise != "", do: Map.put(device, "noise_pub", new_noise), else: device
        account = put_in(account.devices[0], device)
        :ok = Store.put(:accounts, phone, account)
        :ok = Store.put(:devices, device["jid"], device)
        cache_account(account)
        {:reply, {:ok, device}, put_in(state, [:accounts, phone], account)}
      else
        # Fresh primary registration: drop companion devices, their keys/queues
        # and kick their live sessions; the new primary starts clean.
        old_companions =
          for {idx, old} <- account.devices, idx != 0 do
            _ = Store.delete(:devices, old["jid"])
            _ = Store.delete(:signal, "prekeybundle:" <> old["jid"])
            _ = Store.delete(:signal, "prekeys:" <> old["jid"])
            _ = Store.delete(:queues, old["jid"])
            _ = Store.delete(:queues, old["lid"] || "")
            kick_device_session(old["jid"])
            old
          end

        old_primary_jid = device_jid(phone, 0)
        _ = Store.delete(:signal, "prekeybundle:" <> old_primary_jid)
        _ = Store.delete(:signal, "prekeys:" <> old_primary_jid)
        _ = Store.delete(:queues, old_primary_jid)
        :ok = Store.delete(:config, "key_index_list:" <> phone)

        device =
          %{
            "index" => 0,
            "jid" => old_primary_jid,
            "lid" => lid_jid(account.lid_user, 0),
            "phone" => phone,
            "noise_pub" => new_noise,
            "identity_pub" => new_identity,
            "platform" => info[:platform] || "android",
            "primary" => true,
            "registered" => true,
            "paired_at" => System.system_time(:second)
          }

        account =
          account
          |> Map.put(:devices, %{0 => device})
          |> Map.put(:next_device, 1)

        :ok = Store.put(:accounts, phone, account)
        :ok = Store.put(:devices, device["jid"], device)
        cache_account(account)
        bump_accounts_version()

        for old <- old_companions, do: WA.Core.Devices.notify_removed(old)

        {:reply, {:ok, device}, put_in(state, [:accounts, phone], account)}
      end
    end
  end

  def handle_call({:allocate_device, phone, info}, _from, state) do
    account = ensure_account_internal(phone, state)
    index = account.next_device

    device = %{
      "index" => index,
      "jid" => device_jid(phone, index),
      "lid" => lid_jid(account.lid_user, index),
      "phone" => phone,
      "noise_pub" => b64(info[:noise_pub]),
      "identity_pub" => b64(info[:identity_pub]),
      "platform" => info[:platform] || "",
      "paired_at" => System.system_time(:second)
    }

    account =
      account
      |> Map.put(:next_device, index + 1)
      |> put_in([:devices, index], device)

    :ok = Store.put(:accounts, phone, account)
    :ok = Store.put(:devices, device["jid"], device)
    cache_account(account)
    bump_accounts_version()
    {:reply, {:ok, device}, put_in(state, [:accounts, phone], account)}
  end

  def handle_call({:remove_device, jid}, _from, state) do
    case Store.get(:devices, jid) do
      nil ->
        {:reply, {:error, :unknown_device}, state}

      device ->
        phone = device["phone"]
        index = device["index"]

        case Map.fetch(state.accounts, phone) do
          :error ->
            {:reply, {:error, :unknown_account}, state}

          {:ok, account} ->
            account = Map.update!(account, :devices, &Map.delete(&1, index))
            :ok = Store.put(:accounts, phone, account)
            :ok = Store.delete(:devices, jid)
            cache_account(account)
            bump_accounts_version()
            {:reply, {:ok, device}, put_in(state, [:accounts, phone], account)}
        end
    end
  end

  def handle_call({:remove_account, phone}, _from, state) do
    case Map.fetch(state.accounts, phone) do
      :error ->
        {:reply, {:error, :unknown_account}, state}

      {:ok, account} ->
        devices = account.devices || %{}

        device_jids =
          devices
          |> Map.values()
          |> Enum.flat_map(fn d -> [d["jid"], d["lid"]] end)
          |> Enum.reject(&(&1 in [nil, ""]))

        for {_idx, d} <- devices do
          _ = Store.delete(:devices, d["jid"])
        end

        for jid <- device_jids do
          _ = Store.delete(:signal, "prekeybundle:" <> jid)
          _ = Store.delete(:queues, jid)
        end

        lid_user = Integer.to_string(account.lid_user)

        for {k, _} <- Store.all(:config) do
          if is_binary(k) and
               (String.starts_with?(k, "appstate:" <> phone <> ":") or
                  String.starts_with?(k, "appstate:" <> lid_user <> ":") or
                  k == "key_index_list:" <> phone) do
            _ = Store.delete(:config, k)
          end
        end

        for {_idx, d} <- devices do
          kick_device_session(d["jid"])
        end

        :ok = Store.delete(:accounts, phone)
        :ets.delete(@accounts_cache, {:phone, phone})
        :ets.delete(@accounts_cache, {:lid, lid_user})
        bump_accounts_version()
        Logger.info("Accounts: removed #{phone} (#{length(device_jids)} device jids)")
        {:reply, :ok, %{state | accounts: Map.delete(state.accounts, phone)}}
    end
  end

  def handle_call({:lookup_login, username, device_index}, _from, state) do
    username_str = Integer.to_string(username)
    lid_candidate? = WA.Core.Ids.valid_lid_user?(username_str)

    result =
      Enum.find_value(state.accounts, fn {phone, account} ->
        if (lid_candidate? and account.lid_user == username) or phone == username_str do
          case Map.get(account.devices, device_index) do
            nil -> nil
            device -> {:ok, account, device}
          end
        end
      end)

    {:reply, result || {:error, :unknown_device}, state}
  end

  def handle_call({:get_account, phone}, _from, state) do
    {:reply, Map.get(state.accounts, phone), state}
  end

  def handle_call({:get_account_by_lid, lid_user}, _from, state) do
    found =
      if WA.Core.Ids.valid_lid_user?(lid_user) do
        Enum.find_value(state.accounts, fn {_phone, account} ->
          if Integer.to_string(account.lid_user) == lid_user, do: account, else: nil
        end)
      end

    {:reply, found, state}
  end

  def handle_call(:list_accounts, _from, state) do
    {:reply, Enum.map(state.accounts, fn {phone, acc} -> %{summarize(acc) | phone: phone} end),
     state}
  end

  def handle_call({:verify_device_noise_key, jid, noise_pub_b64}, _from, state) do
    case fetch_device(jid) do
      {:ok, device} ->
        case device["noise_pub"] || "" do
          "" ->
            identity = stored_identity_for(device, jid)

            cond do
              identity != "" ->
                # Legacy device with a known Signal identity key: do not bind
                # blindly; require a valid prekey upload with that identity.
                {:reply, {:pending_identity, identity}, state}

              device["provisional"] == true ->
                # Brand-new primary created by this first login: bind its key.
                bind_noise(device, jid, noise_pub_b64, state)

              true ->
                # Existing account without any stored credentials: refuse to
                # hand it to a new claimant (must re-register via OTP).
                {:reply, {:error, :number_in_use}, state}
            end

          stored when stored == noise_pub_b64 ->
            {:reply, :ok, state}

          _other ->
            {:reply, {:error, :noise_key_mismatch}, state}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call(
        {:bind_noise_after_identity, jid, noise_pub_b64, identity_pub_b64},
        _from,
        state
      ) do
    case fetch_device(jid) do
      {:ok, device} ->
        stored_identity = stored_identity_for(device, jid)
        stored_noise = device["noise_pub"] || ""

        cond do
          stored_identity != identity_pub_b64 ->
            {:reply, {:error, :identity_mismatch}, state}

          stored_noise == "" ->
            bind_noise(device, jid, noise_pub_b64, state)

          stored_noise == noise_pub_b64 ->
            {:reply, :ok, state}

          true ->
            {:reply, {:error, :noise_key_mismatch}, state}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:put_signed_identity, jid, signed}, _from, state) do
    case update_device(jid, fn d -> Map.put(d, "signed_identity", b64(signed)) end, state) do
      {:ok, state} -> {:reply, :ok, state}
      {:error, reason} -> {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:put_device_identity_pub, jid, identity_pub_b64}, _from, state) do
    case fetch_device(jid) do
      {:ok, %{"identity_pub" => ^identity_pub_b64}} ->
        {:reply, :ok, state}

      {:ok, _device} ->
        case update_device(jid, fn d -> Map.put(d, "identity_pub", identity_pub_b64) end, state) do
          {:ok, state} -> {:reply, :ok, state}
          {:error, reason} -> {:reply, {:error, reason}, state}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:put_device_signature, jid, signed_payload}, _from, state) do
    with {:ok, device} <- fetch_device(jid),
         signed_b64 when is_binary(signed_b64) <- device["signed_identity"],
         {:ok, signed_fields} <- decode_fields(Base.decode64!(signed_b64)),
         {:ok, sig_fields} <- decode_fields(signed_payload),
         dev_sig when is_binary(dev_sig) <- field_bytes(sig_fields, "deviceSignature"),
         {:ok, full} <- build_full_identity(signed_fields, dev_sig) do
      {:ok, state} =
        update_device(jid, fn d -> Map.put(d, "device_identity", b64(full)) end, state)

      {:reply, :ok, state}
    else
      other ->
        Logger.warning("Accounts: could not merge device signature for #{jid}: #{inspect(other)}")
        {:reply, {:error, :cannot_merge_device_identity}, state}
    end
  end

  ## ── Internals ────────────────────────────────────────────────────────

  defp bind_noise(_device, jid, noise_pub_b64, state) do
    case update_device(
           jid,
           fn d ->
             d |> Map.put("noise_pub", noise_pub_b64) |> Map.delete("provisional")
           end,
           state
         ) do
      {:ok, state} ->
        Logger.info("Accounts: bound Noise static key to #{jid}")
        {:reply, :ok, state}

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  defp ensure_account_internal(phone, state) do
    case Map.fetch(state.accounts, phone) do
      {:ok, account} -> account
      :error -> new_account(phone)
    end
  end

  defp new_account(phone) do
    %{
      phone: phone,
      identity: Noise.generate_keypair(),
      lid_user: WA.Core.Ids.derive_lid_user(phone),
      next_device: 1,
      devices: %{}
    }
  end

  defp summarize(account) do
    %{
      phone: account.phone,
      lid_user: account.lid_user,
      identity_pub: b64(account.identity.public),
      next_device: account.next_device,
      devices: Map.values(account.devices)
    }
  end

  # ── device identity merge helpers ──────────────────────────────────────

  defp stored_identity_for(device, jid) do
    case device["identity_pub"] || "" do
      "" ->
        case Store.get(:signal, "prekeybundle:" <> jid) do
          %{"identity" => id} when is_binary(id) -> id
          _ -> ""
        end

      id ->
        id
    end
  end

  defp kick_device_session(jid) when is_binary(jid) and jid != "" do
    Registry.lookup(WA.SessionRegistry, {:jid, jid})
    |> Enum.map(&elem(&1, 0))
    |> Enum.each(&GenServer.cast(&1, :replaced))
  end

  defp kick_device_session(_), do: :ok

  defp fetch_device(jid) do
    case Store.get(:devices, jid) do
      nil -> {:error, :unknown_device}
      device -> {:ok, device}
    end
  end

  defp update_device(jid, fun, state) do
    case fetch_device(jid) do
      {:error, reason} ->
        {:error, reason}

      {:ok, device} ->
        device = fun.(device)
        :ok = Store.put(:devices, jid, device)
        phone = device["phone"]
        index = device["index"]

        state =
          case Map.fetch(state.accounts, phone) do
            {:ok, account} ->
              account = put_in(account.devices[index], device)
              :ok = Store.put(:accounts, phone, account)
              cache_account(account)
              put_in(state, [:accounts, phone], account)

            :error ->
              state
          end

        {:ok, state}
    end
  end

  defp decode_fields(bytes) when is_binary(bytes) do
    case Codec.decode_proto("ADVSignedDeviceIdentity", bytes) do
      {:ok, %{"fields" => fields}} -> {:ok, fields}
      other -> {:error, other}
    end
  end

  defp field_bytes(fields, name) do
    case Map.get(fields, name) do
      %{"wire" => "bytes", "value" => b64} when is_binary(b64) -> Base.decode64!(b64)
      _ -> nil
    end
  end

  defp build_full_identity(signed_fields, device_signature) do
    with details when is_binary(details) <- field_bytes(signed_fields, "details"),
         ask when is_binary(ask) <- field_bytes(signed_fields, "accountSignatureKey"),
         asig when is_binary(asig) <- field_bytes(signed_fields, "accountSignature") do
      Codec.encode_proto("ADVSignedDeviceIdentity", %{
        "details" => bytes(details),
        "accountSignatureKey" => bytes(ask),
        "accountSignature" => bytes(asig),
        "deviceSignature" => bytes(device_signature)
      })
    else
      _ -> {:error, :incomplete_signed_identity}
    end
  end

  defp b64(data), do: Base.encode64(data)
  defp bytes(data), do: %{"wire" => "bytes", "value" => Base.encode64(data)}
  defp varint(value), do: %{"wire" => "varint", "value" => value}
end
