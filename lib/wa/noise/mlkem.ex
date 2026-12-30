defmodule WA.Noise.MLKEM do
  @moduledoc """
  ML-KEM-512 keypair / decapsulation via the supervised Nim `nim_codec` pool
  (opcodes 0x07 / 0x08). Works regardless of the OpenSSL version linked into
  Erlang `:crypto` (e.g. OpenSSL 3.0 in Debian bookworm Docker images).
  """

  alias WA.Codec.Port
  alias WA.Codec.Supervisor, as: PoolSupervisor

  @cmd_keygen 0x07
  @cmd_decaps 0x08

  @doc "Returns `{pub, priv}` (800-byte ek, 1632-byte FIPS 203 dk). Pass `priv` to `decapsulate/2`."
  def keypair do
    case Port.call(pick_worker(), @cmd_keygen, <<>>) do
      {:ok, <<priv::binary-size(1632), pub::binary-size(800)>>} -> {pub, priv}
      {:error, reason} -> raise "ML-KEM-512 keygen failed: #{inspect(reason)}"
      other -> raise "ML-KEM-512 keygen unexpected reply: #{inspect(other)}"
    end
  end

  @doc "Decapsulates `ct` (768 bytes) with `priv` and returns the 32-byte shared secret (or `{:error, _}`)."
  def decapsulate(priv, ct) when is_binary(priv) and is_binary(ct) do
    case Port.call(pick_worker(), @cmd_decaps, priv <> ct) do
      {:ok, <<ss::binary-size(32)>>} -> ss
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_decaps_reply}
    end
  end

  defp pick_worker do
    names = PoolSupervisor.worker_names()
    index = rem(:erlang.unique_integer([:positive, :monotonic]), tuple_size(names))
    elem(names, index)
  end
end
