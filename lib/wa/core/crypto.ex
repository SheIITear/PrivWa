defmodule WA.Core.Crypto do
  @moduledoc "Server key material, local Noise CA and XEdDSA signatures via the Nim codec."
  alias WA.Codec
  alias WA.Noise
  alias WA.Core.Store
  @config_key "server_crypto"
  @cert_lifetime_seconds 10 * 365 * 24 * 3600
  @cache_key {__MODULE__, :crypto}

  @doc """
  Returns the server crypto material, cached in `:persistent_term` after the
  first load. Building the cert chain costs several codec calls (2 randomized
  XEdDSA signs + 3 protobuf encodes) and previously also triggered a DETS write
  on every call; the material only changes on first boot / legacy upgrade.
  """
  def ensure! do
    case :persistent_term.get(@cache_key, nil) do
      nil -> load_and_cache!()
      crypto -> crypto
    end
  end

  @doc "Drop the in-memory crypto cache (tests / explicit key rotation)."
  def clear_cache do
    _ = :persistent_term.erase(@cache_key)
    :ok
  end

  defp load_and_cache! do
    crypto =
      case Store.get(:config, @config_key) do
        nil ->
          crypto = generate()
          store_crypto!(crypto)
          crypto

        encoded ->
          stored = decode(encoded)

          if stored.registration == nil or stored.mobile_cert == nil or stored.cert_chain == "" do
            crypto = %{
              stored
              | registration: stored.registration || generate_keypair(),
                mobile_cert: stored.mobile_cert || build_mobile_cert(stored.root, stored.static)
            }

            crypto = %{crypto | cert_chain: build_cert_chain(crypto)}
            store_crypto!(crypto)
            crypto
          else
            stored
          end
      end

    :persistent_term.put(@cache_key, crypto)
    crypto
  end

  # Persist server root/registration keys synchronously to DETS immediately.
  # Otherwise Store's ETS mirror + periodic 5s flush can lose freshly generated
  # keys when Docker SIGKILLs a container after its 10s stop grace, rotating the
  # Noise CA root on the next boot and breaking clients patched with the old root.
  defp store_crypto!(crypto) do
    enc = encode(crypto)
    :ok = Store.put(:config, @config_key, enc)

    if :dets.info(:wa_config) != :undefined do
      _ = :dets.insert(:wa_config, {@config_key, enc})
      _ = :dets.sync(:wa_config)
    end

    :persistent_term.put(@cache_key, crypto)
    :ok
  end

  def server_config(cert_mode \\ :web) do
    crypto = ensure!()

    cert_payload =
      case cert_mode do
        :mobile_flat -> crypto.mobile_cert
        _ -> crypto.cert_chain
      end

    %{
      static_priv: crypto.static.private,
      static_pub: crypto.static.public,
      cert_chain: cert_payload,
      force_fallback: Application.get_env(:privwa, :noise_force_fallback, false),
      root_public: crypto.root.public,
      mobile_cert: crypto.mobile_cert,
      registration_public: crypto.registration.public
    }
  end

  def root_public_hex do
    Base.encode16(ensure!().root.public, case: :lower)
  end

  def registration_public_hex do
    Base.encode16(ensure!().registration.public, case: :lower)
  end

  def registration_private do
    ensure!().registration.private
  end

  def sign_xeddsa!(private_key, message) do
    case Codec.sign_xeddsa(private_key, message) do
      {:ok, signature} when byte_size(signature) == 64 -> signature
      {:ok, other} -> raise "unexpected XEdDSA signature size #{byte_size(other)}"
      {:error, reason} -> raise "XEdDSA signing failed: #{inspect(reason)}"
    end
  end

  def generate_keypair, do: Noise.generate_keypair()

  defp generate do
    root = generate_keypair()
    intermediate = generate_keypair()
    static = generate_keypair()
    now = System.system_time(:second)
    not_before = now - 3600
    not_after = now + @cert_lifetime_seconds

    mobile_cert = build_mobile_cert(root, static)
    registration = generate_keypair()

    crypto = %{
      root: root,
      intermediate: intermediate,
      static: static,
      cert_chain: nil,
      mobile_cert: mobile_cert,
      registration: registration
    }

    %{crypto | cert_chain: build_cert_chain(crypto, not_before, not_after)}
  end

  defp build_cert_chain(crypto, not_before \\ nil, not_after \\ nil) do
    now = System.system_time(:second)
    not_before = not_before || now - 3600
    not_after = not_after || now + @cert_lifetime_seconds

    intermediate_details = cert_details(1, 0, crypto.intermediate.public, not_before, not_after)
    intermediate_sig = sign_xeddsa!(crypto.root.private, intermediate_details)
    intermediate_cert = cert(intermediate_details, intermediate_sig)

    leaf_details = cert_details(2, 1, crypto.static.public, not_before, not_after)
    leaf_sig = sign_xeddsa!(crypto.intermediate.private, leaf_details)
    leaf_cert = cert(leaf_details, leaf_sig)

    {:ok, chain} =
      Codec.encode_proto("CertChain", %{
        "leaf" => bytes(leaf_cert),
        "intermediate" => bytes(intermediate_cert)
      })

    chain
  end

  defp build_mobile_cert(root, static) do
    now = System.system_time(:second)
    expires = now + @cert_lifetime_seconds

    {:ok, mobile_details} =
      Codec.encode_proto("NoiseCertificate.Details", %{
        "serial" => varint(2),
        "issuer" => string_field("privwa"),
        "expires" => varint(expires),
        "subject" => string_field("localhost"),
        "key" => bytes(static.public)
      })

    mobile_sig = sign_xeddsa!(root.private, mobile_details)

    {:ok, mobile_cert} =
      Codec.encode_proto("NoiseCertificate", %{
        "details" => bytes(mobile_details),
        "signature" => bytes(mobile_sig)
      })

    mobile_cert
  end

  # CertChain.NoiseCertificate.Details in canonical protobuf field order:
  # 1 serial, 2 issuerSerial, 3 key, 4 notBefore, 5 notAfter.
  defp cert_details(serial, issuer_serial, key, not_before, not_after) do
    <<0x08, pb_varint(serial)::binary, 0x10, pb_varint(issuer_serial)::binary, 0x1A,
      pb_varint(byte_size(key))::binary, key::binary, 0x20, pb_varint(not_before)::binary, 0x28,
      pb_varint(not_after)::binary>>
  end

  defp pb_varint(v) when v < 0x80, do: <<v>>
  defp pb_varint(v), do: <<rem(v, 0x80) + 0x80>> <> pb_varint(div(v, 0x80))

  defp cert(details, signature) do
    {:ok, cert} =
      Codec.encode_proto("CertChain.NoiseCertificate", %{
        "details" => bytes(details),
        "signature" => bytes(signature)
      })

    cert
  end

  defp encode(crypto) do
    %{
      "root" => encode_keypair(crypto.root),
      "intermediate" => encode_keypair(crypto.intermediate),
      "static" => encode_keypair(crypto.static),
      "cert_chain" => Base.encode64(crypto.cert_chain),
      "mobile_cert" => Base.encode64(crypto.mobile_cert),
      "registration" => encode_keypair(crypto.registration)
    }
  end

  defp decode(map) do
    %{
      root: decode_keypair(map["root"]),
      intermediate: decode_keypair(map["intermediate"]),
      static: decode_keypair(map["static"]),
      cert_chain: Base.decode64!(map["cert_chain"]),
      mobile_cert:
        case map["mobile_cert"] do
          nil -> nil
          value -> Base.decode64!(value)
        end,
      registration:
        case map["registration"] do
          nil -> nil
          value -> decode_keypair(value)
        end
    }
  end

  def encode_keypair(keypair) do
    %{"private" => Base.encode64(keypair.private), "public" => Base.encode64(keypair.public)}
  end

  def decode_keypair(map) do
    %{private: Base.decode64!(map["private"]), public: Base.decode64!(map["public"])}
  end

  def bytes(data), do: %{"wire" => "bytes", "value" => Base.encode64(data)}
  def string_field(value), do: %{"wire" => "string", "value" => Base.encode64(value)}
  def varint(value), do: %{"wire" => "varint", "value" => value}
end
