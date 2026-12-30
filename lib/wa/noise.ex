defmodule WA.Noise do
  @moduledoc """
  Classical WhatsApp Noise primitives: Noise_XX / Noise_IK / XXfallback over
  25519, AESGCM and SHA256. Handshake state is immutable and returned by each
  operation.
  """
  import Bitwise

  defstruct [
    :pattern,
    :role,
    :h,
    :ck,
    :key,
    counter: 0,
    tx_key: nil,
    rx_key: nil,
    tx_counter: 0,
    rx_counter: 0,
    complete: false
  ]

  @xx "Noise_XX_25519_AESGCM_SHA256\x00\x00\x00\x00"
  @ik "Noise_IK_25519_AESGCM_SHA256\x00\x00\x00\x00"
  @xx_fallback "Noise_XXfallback_25519_AESGCM_SHA256"
  @xxkem_fs "Noise_XXkem-FS_25519_MLKEM512_AESGCM_SHA256"
  @xxkem_fs_fallback "Noise_XXkem-FSfallback_25519_MLKEM512_AESGCM_SHA256"

  def xx_pattern, do: @xx
  def ik_pattern, do: @ik
  def xx_fallback_pattern, do: @xx_fallback
  def xxkem_fs_pattern, do: @xxkem_fs
  def xxkem_fs_fallback_pattern, do: @xxkem_fs_fallback

  def start(pattern, role, prologue, pre_messages \\ []) do
    h = if byte_size(pattern) == 32, do: pattern, else: :crypto.hash(:sha256, pattern)
    state = %__MODULE__{pattern: pattern, role: role, h: h, ck: h}
    state = mix_hash(state, prologue)
    Enum.reduce(pre_messages, state, fn data, acc -> mix_hash(acc, data) end)
  end

  def mix_hash(%__MODULE__{} = state, data) do
    %{state | h: :crypto.hash(:sha256, state.h <> data)}
  end

  def mix_key(%__MODULE__{} = state, ikm) do
    {ck, key} = hkdf2(state.ck, ikm)
    %{state | ck: ck, key: key, counter: 0}
  end

  def mix_dh(%__MODULE__{} = state, private_key, public_key) do
    state |> mix_key(dh(private_key, public_key))
  end

  def encrypt(%__MODULE__{key: nil}, _plaintext), do: raise(ArgumentError, "noise key not mixed")
  def encrypt(%__MODULE__{} = state, plaintext) do
    nonce = nonce(state.counter)
    {ct, tag} = :crypto.crypto_one_time_aead(:aes_256_gcm, state.key, nonce, plaintext, state.h, true)
    ciphertext = ct <> tag
    {%{state | counter: state.counter + 1} |> mix_hash(ciphertext), ciphertext}
  end

  def decrypt(%__MODULE__{key: nil}, _ciphertext), do: {:error, :noise_key_missing}

  def decrypt(%__MODULE__{} = _state, ciphertext) when byte_size(ciphertext) < 16,
    do: {:error, :noise_ciphertext_too_short}

  def decrypt(%__MODULE__{} = state, ciphertext) do
    nonce = nonce(state.counter)
    ct_size = byte_size(ciphertext) - 16
    <<ct::binary-size(^ct_size), tag::binary>> = ciphertext

    case :crypto.crypto_one_time_aead(:aes_256_gcm, state.key, nonce, ct, state.h, tag, false) do
      :error ->
        {:error, :noise_decrypt_failed}

      plaintext ->
        next = %{state | counter: state.counter + 1} |> mix_hash(ciphertext)
        {:ok, plaintext, next}
    end
  end

  @doc "Split the handshake into transport keys. Initiator tx = first half, responder tx = second half."
  def split(%__MODULE__{} = state) do
    prk = :crypto.mac(:hmac, :sha256, state.ck, <<>>)
    <<first::binary-size(32), second::binary-size(32), _::binary>> = expand(prk, <<>>, <<1>>, 64, <<>>)

    case state.role do
      :initiator ->
        %{state | tx_key: first, rx_key: second, tx_counter: 0, rx_counter: 0, complete: true}

      :responder ->
        %{state | tx_key: second, rx_key: first, tx_counter: 0, rx_counter: 0, complete: true}
    end
  end

  def transport_encrypt(%__MODULE__{complete: true} = state, plaintext) do
    nonce = <<0::64, state.tx_counter::32-big>>

    {ct, tag} =
      :crypto.crypto_one_time_aead(:aes_256_gcm, state.tx_key, nonce, plaintext, <<>>, true)

    {%{state | tx_counter: state.tx_counter + 1}, ct <> tag}
  end

  def transport_decrypt(%__MODULE__{complete: true} = state, ciphertext)
      when byte_size(ciphertext) >= 16 do
    nonce = <<0::64, state.rx_counter::32-big>>
    ct_size = byte_size(ciphertext) - 16
    <<ct::binary-size(^ct_size), tag::binary>> = ciphertext
    next = %{state | rx_counter: state.rx_counter + 1}

    case :crypto.crypto_one_time_aead(:aes_256_gcm, state.rx_key, nonce, ct, <<>>, tag, false) do
      :error -> {:error, next}
      plaintext -> {:ok, plaintext, next}
    end
  end

  def transport_decrypt(state, _), do: {:error, state}

  def dh(private_key, public_key) do
    :crypto.compute_key(:ecdh, public_key, private_key, :x25519)
  end

  def generate_keypair do
    {pub, priv} = :crypto.generate_key(:ecdh, :x25519)
    %{public: pub, private: priv}
  end

  def hkdf2(salt, ikm) do
    <<a::binary-size(32), b::binary-size(32)>> = hkdf(salt, ikm, 64)
    {a, b}
  end

  def hkdf(salt, ikm, length) do
    ikm = if ikm == <<>>, do: <<0::256>>, else: ikm
    prk = :crypto.mac(:hmac, :sha256, salt, ikm)
    expand(prk, <<>>, <<1>>, length, <<>>)
  end

  @doc """
  HKDF-SHA256 with an explicit info string (link-code pairing key derivation):
  PRK = HMAC(salt, ikm); T(i) = HMAC(PRK, T(i-1) | info | i).
  """
  def hkdf_info(salt, ikm, info, length) do
    prk = :crypto.mac(:hmac, :sha256, salt, ikm)
    expand_info(prk, info, 1, length, <<>>)
  end

  defp expand_info(_prk, _info, _counter, remaining, acc) when remaining <= 0, do: acc

  defp expand_info(prk, info, counter, remaining, acc) do
    block = :crypto.mac(:hmac, :sha256, prk, acc <> info <> <<counter>>)
    take = min(32, remaining)
    part = binary_part(block, 0, take)
    expand_info(prk, info, counter + 1, remaining - take, acc <> part)
  end

  defp expand(_prk, _prev, _counter, remaining, acc) when remaining <= 0, do: acc

  defp expand(prk, prev, counter, remaining, acc) do
    block = :crypto.mac(:hmac, :sha256, prk, prev <> counter)
    take = min(32, remaining)
    part = binary_part(block, 0, take)
    expand(prk, block, <<(counter_value(counter) + 1)::8>>, remaining - take, acc <> part)
  end

  defp counter_value(<<n::8>>), do: n

  defp nonce(counter) do
    <<0::64, counter::32-big>>
  end

  def mask_high_bit(<<_::binary-size(31), last::8>>), do: <<0::1, last::7>>
  def put_sign_bit(key, signature_last_byte), do: key <> <<signature_last_byte &&& 0x80>>
end
