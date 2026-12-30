defmodule WA.Noise.Server do
  @moduledoc """
  Server side of the WhatsApp Noise handshake. Supports full XX, IK resume,
  and XXfallback when IK cannot be completed.
  """
  alias WA.Codec
  alias WA.Noise
  require Logger

  def new(config) do
    %{
      static_priv: config.static_priv,
      static_pub: config.static_pub,
      cert_chain: config.cert_chain,
      force_fallback: Map.get(config, :force_fallback, false),
      handshake: nil,
      server_ephemeral_private: nil,
      kem_priv: nil,
      mode: nil,
      client_payload: nil,
      client_static_pub: nil
    }
  end

  @doc "Process a HandshakeMessage containing ClientHello and return ServerHello bytes."
  def handle_client_hello(payload, server, prologue) do
    with {:ok, outer} <- Codec.decode_proto("HandshakeMessage", payload),
         {:ok, hellos} <- nested(outer, "clientHello"),
         {:ok, hello} <- Codec.decode_proto("HandshakeMessage.ClientHello", hellos) do
      fields = hello["fields"] || %{}
      ephemeral = bytes_value(fields["ephemeral"])
      encrypted_static = bytes_value(fields["static"])
      encrypted_payload = bytes_value(fields["payload"])
      ext_ephemeral = bytes_value(fields["extendedEphemeral"])
      ext_ciphertext = bytes_value(fields["extendedCiphertext"])
      pq_mode = varint_value(fields["pqMode"])

      Logger.info(
        "ClientHello: eph=#{sz(ephemeral)} static=#{sz(encrypted_static)} payload=#{sz(encrypted_payload)} " <>
          "extEph=#{sz(ext_ephemeral)} extCt=#{sz(ext_ciphertext)} pqMode=#{inspect(pq_mode)}"
      )

      cond do
        is_nil(ephemeral) or byte_size(ephemeral) != 32 ->
          {:error, :bad_client_ephemeral}

        ext_ephemeral != nil or ext_ciphertext != nil ->
          pq_responder(server, prologue, ephemeral, Noise.xxkem_fs_fallback_pattern(), :xxkem_fs_fallback)

        # Fresh PQ handshake (no cached server keys): ClientHello = ephemeral +
        # pqMode = XXKEM_FS (2).
        pq_mode == 2 ->
          pq_responder(server, prologue, ephemeral, Noise.xxkem_fs_pattern(), :xxkem_fs)

        encrypted_static != nil and encrypted_payload != nil and not server.force_fallback ->
          case ik_server(server, prologue, ephemeral, encrypted_static, encrypted_payload) do
            {:ok, hello_fields, hs, eph_priv, client_payload, client_static} ->
              with {:ok, server_hello} <- encode_server_hello(hello_fields) do
                {:ok, server_hello,
                 %{
                   server
                   | handshake: hs,
                     server_ephemeral_private: eph_priv,
                     mode: :ik,
                     client_payload: client_payload,
                     client_static_pub: client_static
                 }}
              end

            {:error, _reason} ->
              xx_responder(server, prologue, ephemeral, :xx_fallback, encrypted_static, encrypted_payload)
          end

        encrypted_static != nil and encrypted_payload != nil ->
          xx_responder(server, prologue, ephemeral, :xx_fallback, encrypted_static, encrypted_payload)

        true ->
          xx_responder(server, prologue, ephemeral, :xx, nil, nil)
      end
    end
  end

  @doc "Process ClientFinish and return transport state plus decoded ClientPayload."
  def handle_client_finish(payload, %{handshake: %Noise{} = hs} = server) do
    with {:ok, outer} <- Codec.decode_proto("HandshakeMessage", payload),
         {:ok, finish_bytes} <- nested(outer, "clientFinish"),
         {:ok, finish} <- Codec.decode_proto("HandshakeMessage.ClientFinish", finish_bytes) do
      fields = finish["fields"] || %{}
      encrypted_static = bytes_value(fields["static"])
      encrypted_payload = bytes_value(fields["payload"])
      ext_ciphertext = bytes_value(fields["extendedCiphertext"])

      cond do
        server.mode in [:xxkem_fs, :xxkem_fs_fallback] ->
          pq_client_finish(server, hs, encrypted_static, encrypted_payload, ext_ciphertext)

        is_nil(encrypted_static) or byte_size(encrypted_static) == 0 ->
          {:error, :missing_client_static}

        is_nil(encrypted_payload) or byte_size(encrypted_payload) == 0 ->
          {:error, :missing_client_payload}

        true ->
          with {:ok, client_static, hs} <- Noise.decrypt(hs, encrypted_static),
               {:ok, client_static} <- client_static_key(client_static),
               hs <- Noise.mix_dh(hs, server.server_ephemeral_private, client_static),
               {:ok, client_payload, hs} <- Noise.decrypt(hs, encrypted_payload) do
            transport = Noise.split(hs)
            {:ok, transport, client_payload, %{server | handshake: transport, client_payload: client_payload, client_static_pub: client_static}}
          else
            {:error, reason} -> {:error, reason}
          end
      end
    else
      {:error, reason} -> {:error, reason}
    end
  end


  @pq_kem_name "MLKEM512"

  defp pq_responder(server, prologue, client_ephemeral, pattern, mode) do
    hs = Noise.start(pattern, :responder, prologue, [client_ephemeral])
    server_ephemeral = Noise.generate_keypair()
    hs = Noise.mix_hash(hs, server_ephemeral.public)
    hs = Noise.mix_key(hs, Noise.dh(server_ephemeral.private, client_ephemeral))
    {hs, static_cipher} = Noise.encrypt(hs, server.static_pub)
    hs = Noise.mix_key(hs, Noise.dh(server.static_priv, client_ephemeral))
    {kem_pub, kem_priv} = WA.Noise.MLKEM.keypair()
    pq_payload = pq_server_hello_payload(kem_pub, server.cert_chain)
    {hs, payload_cipher} = Noise.encrypt(hs, pq_payload)

    fields = %{
      "ephemeral" => bytes(server_ephemeral.public),
      "static" => bytes(static_cipher),
      "payload" => bytes(payload_cipher)
    }

    with {:ok, server_hello} <- encode_server_hello(fields) do
      {:ok, server_hello,
       %{
         server
         | handshake: hs,
           server_ephemeral_private: server_ephemeral.private,
           kem_priv: kem_priv,
           mode: mode
       }}
    end
  end

  defp pq_server_hello_payload(kem_pub, cert_chain) do
    <<0x01, 0x00, byte_size(@pq_kem_name)>> <>
      @pq_kem_name <>
      <<0x02, 0x03, 0x20>> <> kem_pub <> cert_chain
  end

  defp pq_client_finish(server, hs, encrypted_static, encrypted_payload, ext_ciphertext) do
    with :ok <- pq_require_fields(encrypted_static, encrypted_payload, ext_ciphertext),
         ct <- pq_strip_ct_tlv(ext_ciphertext),
         ss <- WA.Noise.MLKEM.decapsulate(server.kem_priv, ct),
         hs <- Noise.mix_hash(hs, ct),
         hs <- Noise.mix_key(hs, ss),
         {:ok, client_static, hs} <- Noise.decrypt(hs, encrypted_static),
         {:ok, client_static} <- client_static_key(client_static),
         hs <- Noise.mix_key(hs, Noise.dh(server.server_ephemeral_private, client_static)),
         {:ok, client_payload, hs} <- Noise.decrypt(hs, encrypted_payload) do
      transport = Noise.split(hs)
      {:ok, transport, client_payload, %{server | handshake: transport, client_payload: client_payload, client_static_pub: client_static}}
    else
      {:error, reason} -> {:error, reason}
    end
  end

  defp pq_require_fields(encrypted_static, encrypted_payload, ext_ciphertext) do
    cond do
      is_nil(ext_ciphertext) or byte_size(ext_ciphertext) < 16 -> {:error, :missing_pq_ciphertext}
      is_nil(encrypted_static) or byte_size(encrypted_static) == 0 -> {:error, :missing_client_static}
      is_nil(encrypted_payload) or byte_size(encrypted_payload) == 0 -> {:error, :missing_client_payload}
      true -> :ok
    end
  end

  defp pq_strip_ct_tlv(<<0x01, 0x03, 0x00, rest::binary>>) when byte_size(rest) == 768, do: rest
  defp pq_strip_ct_tlv(ct), do: ct

  defp sz(nil), do: "-"
  defp sz(bin) when is_binary(bin), do: byte_size(bin)

  defp varint_value(%{"wire" => "varint", "value" => v}) when is_integer(v), do: v
  defp varint_value(_), do: nil

  defp client_static_key(pub) when byte_size(pub) == 32, do: {:ok, pub}
  defp client_static_key(_), do: {:error, :bad_client_static}

  defp xx_responder(server, prologue, client_ephemeral, mode, _ignored_static, _ignored_payload) do
    with {:ok, pattern} <- xx_pattern(mode) do
      pre_messages = if mode == :xx_fallback, do: [client_ephemeral], else: []

      hs = Noise.start(pattern, :responder, prologue, pre_messages)

      hs =
        if mode == :xx do
          Noise.mix_hash(hs, client_ephemeral)
        else
          hs
        end

      server_ephemeral = Noise.generate_keypair()
      hs = Noise.mix_hash(hs, server_ephemeral.public)
      hs = Noise.mix_key(hs, Noise.dh(server_ephemeral.private, client_ephemeral))
      {hs, static_cipher} = Noise.encrypt(hs, server.static_pub)
      hs = Noise.mix_key(hs, Noise.dh(server.static_priv, client_ephemeral))
      {hs, payload_cipher} = Noise.encrypt(hs, server.cert_chain)

      fields = %{
        "ephemeral" => bytes(server_ephemeral.public),
        "static" => bytes(static_cipher),
        "payload" => bytes(payload_cipher)
      }

      with {:ok, server_hello} <- encode_server_hello(fields) do
        {:ok, server_hello,
         %{
           server
           | handshake: hs,
             server_ephemeral_private: server_ephemeral.private,
             mode: mode
         }}
      end
    end
  end

  ## IK responder.
  defp ik_server(server, prologue, client_ephemeral, encrypted_static, encrypted_payload) do
    hs = Noise.start(Noise.ik_pattern(), :responder, prologue, [server.static_pub])
    hs = Noise.mix_hash(hs, client_ephemeral)
    hs = Noise.mix_key(hs, Noise.dh(server.static_priv, client_ephemeral))

    with {:ok, client_static, hs} <- Noise.decrypt(hs, encrypted_static),
         {:ok, client_static} <- client_static_key(client_static),
         hs <- Noise.mix_key(hs, Noise.dh(server.static_priv, client_static)),
         {:ok, client_payload, hs} <- Noise.decrypt(hs, encrypted_payload) do
      server_ephemeral = Noise.generate_keypair()
      hs = Noise.mix_hash(hs, server_ephemeral.public)
      hs = Noise.mix_key(hs, Noise.dh(server_ephemeral.private, client_ephemeral))
      hs = Noise.mix_key(hs, Noise.dh(server_ephemeral.private, client_static))
      {hs, payload_cipher} = Noise.encrypt(hs, <<>>)

      fields = %{
        "ephemeral" => bytes(server_ephemeral.public),
        "payload" => bytes(payload_cipher)
      }

      {:ok, fields, hs, server_ephemeral.private, client_payload, client_static}
    else
      {:error, reason} -> {:error, reason}
    end
  end

  defp xx_pattern(:xx), do: {:ok, Noise.xx_pattern()}
  defp xx_pattern(:xx_fallback), do: {:ok, Noise.xx_fallback_pattern()}

  defp encode_server_hello(fields) do
    with {:ok, nested} <- Codec.encode_proto("HandshakeMessage.ServerHello", fields),
         {:ok, outer} <- Codec.encode_proto("HandshakeMessage", %{"serverHello" => bytes(nested)}) do
      {:ok, outer}
    end
  end

  defp nested(outer, field) do
    case bytes_value(get_in(outer, ["fields", field])) do
      nil -> {:error, {:missing_handshake_field, field}}
      value -> {:ok, value}
    end
  end

  defp bytes_value(%{"wire" => "bytes", "value" => value}) when is_binary(value) do
    if value == "", do: nil, else: Base.decode64!(value)
  end

  defp bytes_value(_), do: nil

  defp bytes(data), do: %{"wire" => "bytes", "value" => Base.encode64(data)}
end
