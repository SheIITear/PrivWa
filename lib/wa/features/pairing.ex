defmodule WA.Features.Pairing do

  use GenServer
  require Logger
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Noise
  @code_regex Regex.import(~r/[^0-9A-Z]/E)
  @pbkdf2_iterations 131_072
  @bundle_info "link_code_pairing_key_bundle_encryption_key"
  @adv_info "adv_secret"
  @ttl_seconds 160
  @sweep_interval_ms 30_000

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  ## ── Public API ────────────────────────────────────────────────────────

  @doc "Register a companion_hello. Returns the pairing ref (binary) the server issued."
  def companion_hello(session_pid, phone_jid, wrapped_companion_eph, noise_pub, platform_display) do
    GenServer.call(__MODULE__, {:companion_hello, session_pid, phone_jid, wrapped_companion_eph, noise_pub, platform_display})
  end

  def list_pending, do: GenServer.call(__MODULE__, :list_pending)

  def active_codes, do: list_pending()

  @doc "Approve a pending request with the 8-character code the user typed on the phone."
  def approve(ref_id, code), do: GenServer.call(__MODULE__, {:approve, ref_id, code})

  @doc "Complete pairing: decrypt the key bundle, derive the ADV secret, allocate the device."
  def companion_finish(session_pid, ref, wrapped_bundle, companion_identity_pub) do
    GenServer.call(__MODULE__, {:companion_finish, session_pid, ref, wrapped_bundle, companion_identity_pub})
  end


  @doc """
  Register a companion_hello that will be approved by a connected primary
  device (device 0) instead of the built-in simulated phone. Returns the
  pairing ref; the caller forwards the hello to the primary session.
  """
  def companion_hello_primary(session_pid, phone_jid, wrapped_eph, noise_pub, platform) do
    GenServer.call(__MODULE__, {:companion_hello_primary, session_pid, phone_jid, wrapped_eph, noise_pub, platform})
  end

  @doc "Record the primary's primary_hello for a pending primary-driven pairing."
  def primary_hello(ref, wrapped_primary_eph, primary_identity_pub) do
    GenServer.call(__MODULE__, {:primary_hello, ref, wrapped_primary_eph, primary_identity_pub})
  end

  @doc "Whether a pending pairing is driven by a real primary or by the simulated phone."
  def entry_mode(ref), do: GenServer.call(__MODULE__, {:entry_mode, ref})

  @doc "Record the companion_finish forwarded from the companion to the primary."
  def forward_companion_finish(ref, wrapped_bundle, companion_identity_pub) do
    GenServer.call(__MODULE__, {:forward_companion_finish, ref, wrapped_bundle, companion_identity_pub})
  end

  @doc """
  Complete a primary-driven pairing: the primary uploaded `<pair-device>` with
  the companion's noise key and the account-signed/HMAC'd device identity.
  Allocates the companion device and returns the container to push in
  pair-success.
  """
  def complete_primary_pairing(ref, device_identity_container, noise_pub, platform) do
    GenServer.call(__MODULE__, {:complete_primary_pairing, ref, device_identity_container, noise_pub, platform})
  end

  @doc "Phone number of the account a pending pairing ref belongs to."
  def entry_phone(ref), do: GenServer.call(__MODULE__, {:entry_phone, ref})

  @doc "Session pid of the companion waiting on a pending pairing ref."
  def companion_session(ref), do: GenServer.call(__MODULE__, {:companion_session, ref})

  def ref_id(ref), do: Base.url_encode64(ref, padding: false)

  ## ── GenServer ────────────────────────────────────────────────────────

  @impl true
  def init(:ok) do
    Process.send_after(self(), :sweep, @sweep_interval_ms)
    {:ok, %{pending: %{}}}
  end

  @impl true
  def handle_info(:sweep, state) do
    now = System.system_time(:second)

    pending =
      state.pending
      |> Enum.reject(fn {_id, e} -> now - e.created_at > @ttl_seconds end)
      |> Map.new()

    expired = map_size(state.pending) - map_size(pending)

    if expired > 0 do
      Logger.info("Pairing: expired #{expired} stale pending request(s)")
    end

    Process.send_after(self(), :sweep, @sweep_interval_ms)
    {:noreply, %{state | pending: pending}}
  end

  @impl true
  def handle_call({:companion_hello, pid, phone_jid, wrapped_eph, noise_pub, platform}, _from, state) do
    {ref, entry} = new_entry(pid, phone_jid, wrapped_eph, noise_pub, platform, :simulated, :awaiting_code)

    IO.puts(
      "\e[1;33m[PAIRING]\e[0m #{phone_jid} → awaiting 8-character code (ref #{entry.ref_id})"
    )

    {:reply, {:ok, ref}, put_in(state, [:pending, entry.ref_id], entry)}
  end

  def handle_call({:companion_hello_primary, pid, phone_jid, wrapped_eph, noise_pub, platform}, _from, state) do
    {ref, entry} = new_entry(pid, phone_jid, wrapped_eph, noise_pub, platform, :primary, :awaiting_primary)

    IO.puts(
      "\e[1;33m[PAIRING]\e[0m #{phone_jid} → awaiting primary approval on device 0 (ref #{entry.ref_id})"
    )

    {:reply, {:ok, ref}, put_in(state, [:pending, entry.ref_id], entry)}
  end

  def handle_call({:companion_session, ref}, _from, state) do
    reply =
      case find_entry(state, ref) do
        {_id, %{session_pid: pid}} -> {:ok, pid}
        _ -> :error
      end

    {:reply, reply, state}
  end

  def handle_call({:entry_phone, ref}, _from, state) do
    reply =
      case find_entry(state, ref) do
        {_id, %{phone: phone}} when is_binary(phone) -> {:ok, phone}
        _ -> :error
      end

    {:reply, reply, state}
  end

  def handle_call({:entry_mode, ref}, _from, state) do
    mode =
      case find_entry(state, ref) do
        {_id, %{mode: mode}} -> mode
        nil -> nil
      end

    {:reply, mode, state}
  end

  def handle_call({:primary_hello, ref, wrapped_primary, primary_identity_pub}, _from, state) do
    case find_entry(state, ref) do
      {id, %{mode: :primary} = entry} ->
        entry = %{
          entry
          | status: :primary_hello,
            wrapped_primary_eph: wrapped_primary,
            primary_identity_pub: primary_identity_pub
        }

        {:reply, {:ok, %{companion_pid: entry.session_pid, phone: entry.phone, ref: entry.ref}},
         put_in(state, [:pending, id], entry)}

      {_id, _entry} ->
        {:reply, {:error, :not_primary_pairing}, state}

      nil ->
        {:reply, {:error, :unknown_ref}, state}
    end
  end

  def handle_call({:forward_companion_finish, ref, wrapped_bundle, companion_identity_pub}, _from, state) do
    case find_entry(state, ref) do
      {id, %{mode: :primary} = entry} ->
        entry = %{
          entry
          | status: :companion_finish,
            wrapped_bundle: wrapped_bundle,
            companion_identity_pub: companion_identity_pub
        }

        {:reply, {:ok, %{phone: entry.phone, phone_jid: entry.phone_jid, companion_pid: entry.session_pid, ref: entry.ref}},
         put_in(state, [:pending, id], entry)}

      {_id, _entry} ->
        {:reply, {:error, :not_primary_pairing}, state}

      nil ->
        {:reply, {:error, :unknown_ref}, state}
    end
  end

  def handle_call({:complete_primary_pairing, ref, container, noise_pub, platform}, _from, state) do
    case find_entry(state, ref) do
      {id, %{mode: :primary, status: :companion_finish} = entry} ->
        _account = Accounts.ensure_account(entry.phone)

        with {:ok, device} <-
               Accounts.allocate_device(entry.phone,
                 noise_pub: noise_pub || <<>>,
                 identity_pub: entry.companion_identity_pub || <<>>,
                 platform: platform || entry.platform || "link-code"
               ) do
          # The container is ADVSignedDeviceIdentityHMAC{details, hmac}: the
          # inner details are the account-signed ADVSignedDeviceIdentity that
          # the companion later augments with its deviceSignature.
          case container_details(container) do
            nil ->
              Logger.warning("Pairing: pair-device container had no details for #{device["jid"]}")

            details ->
              :ok = Accounts.put_device_signed_identity(device["jid"], details)
          end

          entry = %{entry | status: :paired, pair_device_jid: device["jid"]}

          {:reply,
           {:ok,
            %{
              device: device,
              container: container,
              companion_pid: entry.session_pid,
              phone: entry.phone,
              phone_jid: entry.phone_jid
            }}, put_in(state, [:pending, id], entry)}
        else
          {:error, reason} -> {:reply, {:error, reason}, state}
        end

      {_id, _entry} ->
        {:reply, {:error, :not_ready}, state}

      nil ->
        {:reply, {:error, :unknown_ref}, state}
    end
  end

  def handle_call(:list_pending, _from, state) do
    entries =
      state.pending
      |> Map.values()
      |> Enum.map(fn e ->
        %{
          ref_id: e.ref_id,
          phone: e.phone,
          phone_jid: e.phone_jid,
          platform: e.platform,
          status: e.status,
          mode: Map.get(e, :mode, :simulated),
          created_at: e.created_at
        }
      end)
      |> Enum.sort_by(& &1.created_at)

    {:reply, entries, state}
  end

  def handle_call({:approve, ref_id, code}, _from, state) do
    code = normalize_code(code)

    case Map.fetch(state.pending, ref_id) do
      {:ok, %{status: :awaiting_code, mode: :simulated} = entry} ->
        # Simulated-phone approval is only allowed for accounts that do not
        # have a real primary device (device 0); a real primary must approve
        # companion links itself.
        existing_primary? =
          case Accounts.get_account(entry.phone) do
            %{devices: devices} when is_map(devices) -> Map.has_key?(devices, 0)
            _ -> false
          end

        if existing_primary? do
          {:reply, {:error, :primary_device_exists}, state}
        else
        case unwrap_ephemeral(entry.wrapped_companion_eph, code) do
          {:ok, companion_eph_pub} when byte_size(companion_eph_pub) == 32 ->
            primary_eph = Noise.generate_keypair()
            wrapped_primary = wrap_ephemeral(primary_eph.public, code)

            entry =
              %{entry | status: :approved, code_ts: System.system_time(:second)}
              |> Map.put(:companion_eph_pub, companion_eph_pub)
              |> Map.put(:primary_eph, primary_eph)
              |> Map.put(:wrapped_primary_eph, wrapped_primary)

            account = Accounts.ensure_account(entry.phone)
            # Tell the session to push the primary_hello notification.
            send(entry.session_pid, {:pairing_approved, entry.ref, wrapped_primary, account.identity.public})

            IO.puts(
              "\e[1;33m[PAIRING]\e[0m #{entry.phone_jid} → code #{format_code(code)} approved (ref #{entry.ref_id})"
            )

            {:reply, :ok, put_in(state, [:pending, ref_id], entry)}

          {:ok, other} ->
            {:reply, {:error, {:bad_companion_ephemeral, byte_size(other)}}, state}

          :error ->
            {:reply, {:error, :malformed_wrapped_key}, state}
        end

        end

      {:ok, %{status: :approved}} ->
        {:reply, {:error, :already_approved}, state}

      {:ok, %{mode: :primary}} ->
        {:reply, {:error, :primary_approval_required}, state}

      :error ->
        {:reply, {:error, :unknown_ref}, state}
    end
  end

  def handle_call({:companion_finish, pid, ref, wrapped_bundle, companion_identity_pub}, _from, state) do
    ref_id = ref_id(ref)

    case Map.fetch(state.pending, ref_id) do
      {:ok, %{status: :approved, session_pid: ^pid} = entry} ->
        account = Accounts.ensure_account(entry.phone)

        with {:ok, adv_secret} <- derive_adv_secret(entry, account, wrapped_bundle, companion_identity_pub),
             {:ok, device} <-
               Accounts.allocate_device(entry.phone,
                 noise_pub: entry.noise_pub,
                 identity_pub: companion_identity_pub,
                 platform: entry.platform
               ) do
          {device_identity, signed_identity} =
            Accounts.issue_device_identity(account, companion_identity_pub, adv_secret)

          :ok = Accounts.put_device_signed_identity(device["jid"], signed_identity)

          state = %{state | pending: Map.delete(state.pending, ref_id)}
          {:reply, {:ok, %{device: device, device_identity: device_identity, account: account}}, state}
        else
          {:error, reason} -> {:reply, {:error, reason}, state}
        end

      {:ok, _entry} ->
        {:reply, {:error, :not_approved}, state}

      :error ->
        {:reply, {:error, :unknown_ref}, state}
    end
  end

  ## ── Link-code cryptography (primary side) ────────────────────────────

  # Display is XXXX-XXXX; PBKDF2 uses the bare 8 Crockford Base32 characters.
  defp normalize_code(code) do
    code
    |> to_string()
    |> String.upcase()
    |> String.replace(@code_regex, "")
  end

  defp format_code(code) when is_binary(code) and byte_size(code) == 8 do
    binary_part(code, 0, 4) <> "-" <> binary_part(code, 4, 4)
  end

  defp format_code(code), do: to_string(code)

  # wrapped = salt(32) ‖ iv(16) ‖ AES-256-CTR(PBKDF2(code, salt, 2<<16, 32), iv, pubkey)
  defp unwrap_ephemeral(<<salt::binary-size(32), iv::binary-size(16), ct::binary-size(32)>>, code) do
    key = :crypto.pbkdf2_hmac(:sha256, code, salt, @pbkdf2_iterations, 32)
    {:ok, :crypto.crypto_one_time(:aes_256_ctr, key, iv, ct, false)}
  end

  defp unwrap_ephemeral(_, _), do: :error

  defp wrap_ephemeral(pub, code) do
    salt = :crypto.strong_rand_bytes(32)
    iv = :crypto.strong_rand_bytes(16)
    key = :crypto.pbkdf2_hmac(:sha256, code, salt, @pbkdf2_iterations, 32)
    ct = :crypto.crypto_one_time(:aes_256_ctr, key, iv, pub, true)
    salt <> iv <> ct
  end

  # wrapped bundle = finishSalt(32) ‖ iv(12) ‖ AES-256-GCM(key, iv,
  #   companion_identity_pub ‖ primary_identity_pub ‖ adv_root_secret)
  defp derive_adv_secret(entry, account, wrapped_bundle, companion_identity_pub_child)
       when byte_size(wrapped_bundle) >= 44 do
    body_size = byte_size(wrapped_bundle) - 44
    <<salt::binary-size(32), iv::binary-size(12), body::binary-size(^body_size)>> = wrapped_bundle
    ct_size = byte_size(body) - 16
    <<ct::binary-size(^ct_size), tag::binary>> = body

    ephemeral_shared = Noise.dh(entry.primary_eph.private, entry.companion_eph_pub)
    bundle_key = Noise.hkdf_info(salt, ephemeral_shared, @bundle_info, 32)

    case :crypto.crypto_one_time_aead(:aes_256_gcm, bundle_key, iv, ct, <<>>, tag, false) do
      :error ->
        {:error, :key_bundle_decrypt_failed}

      <<companion_id::binary-size(32), primary_id::binary-size(32), adv_root::binary-size(32)>> ->
        if primary_id != account.identity.public do
          {:error, :primary_identity_mismatch}
        else
          if byte_size(companion_identity_pub_child) > 0 and companion_id != companion_identity_pub_child do
            {:error, :companion_identity_mismatch}
          else
            identity_shared = Noise.dh(account.identity.private, companion_id)
            adv_secret = Noise.hkdf_info(<<>>, ephemeral_shared <> identity_shared <> adv_root, @adv_info, 32)
            {:ok, adv_secret}
          end
        end

      _ ->
        {:error, :key_bundle_bad_size}
    end
  end

  defp derive_adv_secret(_entry, _account, _bundle, _), do: {:error, :malformed_key_bundle}

  defp phone_part(jid) do
    case String.split(jid, "@", parts: 2) do
      [user, _] -> user
      [user] -> user
    end
  end

  defp new_entry(pid, phone_jid, wrapped_eph, noise_pub, platform, mode, status) do
    phone = phone_part(phone_jid)

    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    ref = for _ <- 1..16, into: "", do: String.at(alphabet, :rand.uniform(String.length(alphabet)) - 1)

    entry = %{
      ref_id: ref_id(ref),
      ref: ref,
      session_pid: pid,
      phone: phone,
      phone_jid: phone_jid,
      wrapped_companion_eph: wrapped_eph,
      companion_eph_pub: nil,
      noise_pub: noise_pub,
      platform: platform,
      code_ts: 0,
      status: status,
      mode: mode,
      primary_eph: nil,
      wrapped_primary_eph: nil,
      primary_identity_pub: nil,
      companion_identity_pub: nil,
      wrapped_bundle: nil,
      pair_device_jid: nil,
      created_at: System.system_time(:second)
    }

    {ref, entry}
  end

  defp find_entry(state, ref) do
    key =
      cond do
        is_binary(ref) and byte_size(ref) == 16 -> ref_id(ref)
        is_binary(ref) -> ref
        true -> nil
      end

    case key && Map.fetch(state.pending, key) do
      {:ok, entry} -> {key, entry}
      _ -> nil
    end
  end

  defp container_details(container) when is_binary(container) do
    case Codec.decode_proto("ADVSignedDeviceIdentityHMAC", container) do
      {:ok, %{"fields" => fields}} ->
        case fields["details"] do
          %{"wire" => "bytes", "value" => b64} when is_binary(b64) -> Base.decode64!(b64)
          _ -> nil
        end

      _ ->
        nil
    end
  end

  defp container_details(_), do: nil
end
