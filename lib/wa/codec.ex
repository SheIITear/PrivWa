defmodule WA.Codec do
  @moduledoc """
  Public codec facade. All WABinary and protobuf schema work happens in the
  Nim executable; this module only frames JSON and correlates calls.
  """
  alias WA.Codec.Port
  alias WA.Codec.Supervisor, as: PoolSupervisor

  @decode_node 0x01
  @encode_node 0x02
  @decode_proto 0x03
  @encode_proto 0x04
  @sign_xeddsa 0x05
  @verify_xeddsa 0x06
  @ed25519_base_scalar 0x09
  @ed25519_scalar_mult 0x0A

  def decode_node(bytes) when is_binary(bytes) do
    call(@decode_node, bytes, :decode_node, fn out -> JSON.decode(out) end)
  end

  def encode_node(node) do
    call(@encode_node, JSON.encode_to_iodata!(node), :encode_node, fn out -> {:ok, out} end)
  end

  @doc "Like decode_node/1 but also returns the codec round-trip latency in µs."
  def decode_node_timed(bytes) when is_binary(bytes) do
    {result, us} = call_timed(@decode_node, bytes, :decode_node, fn out -> JSON.decode(out) end)
    {result, us}
  end

  @doc "Like encode_node/1 but also returns the codec round-trip latency in µs."
  def encode_node_timed(node) do
    {result, us} =
      call_timed(@encode_node, JSON.encode_to_iodata!(node), :encode_node, fn out ->
        {:ok, out}
      end)

    {result, us}
  end

  def decode_proto(type, bytes) do
    payload = JSON.encode!(%{"type" => type, "data" => Base.encode64(bytes)})
    call(@decode_proto, payload, :decode_proto, fn out -> JSON.decode(out) end)
  end

  def encode_proto(type, fields) do
    payload = JSON.encode!(%{"type" => type, "fields" => fields})
    call(@encode_proto, payload, :encode_proto, fn out -> {:ok, out} end)
  end

  def sign_xeddsa(private_key, message) do
    payload =
      JSON.encode!(%{
        "private_key" => Base.encode64(private_key),
        "message" => Base.encode64(message)
      })

    call(@sign_xeddsa, payload, :sign_xeddsa, fn out -> {:ok, out} end)
  end

  @doc "Verify an XEdDSA signature (Curve25519 identity key)."
  def verify_xeddsa(public_key, message, signature)
      when is_binary(public_key) and is_binary(message) and is_binary(signature) do
    payload =
      JSON.encode!(%{
        "public_key" => Base.encode64(public_key),
        "message" => Base.encode64(message),
        "signature" => Base.encode64(signature)
      })

    case call(@verify_xeddsa, payload, :verify_xeddsa, fn out -> {:ok, out} end) do
      {:ok, "ok"} -> true
      _ -> false
    end
  end

  @doc "Ed25519 base-point scalar multiplication (libsodium clamped, 32B compressed point)."
  def ed25519_base_scalar(scalar) when is_binary(scalar) do
    payload = JSON.encode!(%{"scalar" => Base.encode64(scalar)})
    call(@ed25519_base_scalar, payload, :ed25519_base_scalar, fn out -> {:ok, out} end)
  end

  @doc "Ed25519 point scalar multiplication (libsodium clamped, 32B compressed point)."
  def ed25519_scalar_mult(point, scalar) when is_binary(point) and is_binary(scalar) do
    payload = JSON.encode!(%{"scalar" => Base.encode64(scalar), "point" => Base.encode64(point)})
    call(@ed25519_scalar_mult, payload, :ed25519_scalar_mult, fn out -> {:ok, out} end)
  end

  defp call(command, payload, op, transform) do
    {result, _us} = call_timed(command, payload, op, transform)
    result
  end

  defp call_timed(command, payload, op, transform) do
    worker = pick_worker()
    started = System.monotonic_time(:microsecond)

    result =
      case Port.call(worker, command, payload) do
        {:ok, bytes} ->
          case transform.(bytes) do
            {:ok, value} -> {:ok, value}
            {:error, reason} -> {:error, {:invalid_codec_json, reason}}
          end

        {:error, {:codec_error, text}} ->
          {:error, {:codec_error, text}}

        {:error, reason} ->
          {:error, reason}
      end

    us = System.monotonic_time(:microsecond) - started
    WA.Core.Telemetry.record_codec(op, us, match?({:ok, _}, result))
    {result, us}
  end

  defp pick_worker do
    names = PoolSupervisor.worker_names()
    index = rem(:erlang.unique_integer([:positive, :monotonic]), tuple_size(names))
    elem(names, index)
  end

  @compile {:inline, attr: 2, children: 1, child: 2, tag: 1}

  # Convenience helpers used throughout the protocol code.
  def node(tag, attrs \\ %{}, children \\ []) when is_binary(tag) do
    %{"tag" => tag, "attrs" => attrs}
    |> maybe_put_children(children)
  end

  def text_node(tag, attrs, content) when is_binary(content) do
    %{"tag" => tag, "attrs" => attrs, "content" => content}
  end

  def bin_node(tag, attrs, bytes) when is_binary(bytes) do
    %{"tag" => tag, "attrs" => attrs, "content_b64" => Base.encode64(bytes)}
  end

  def children(%{"children" => children}), do: children
  def children(_), do: []

  def child(node, tag), do: Enum.find(children(node), &(&1["tag"] == tag))

  def child_content(node, tag) do
    case child(node, tag) do
      nil -> nil
      %{"content_b64" => b64} -> Base.decode64!(b64)
      %{"content" => text} -> text
      _ -> nil
    end
  end

  def attr(%{"attrs" => attrs}, key) when is_map(attrs), do: Map.get(attrs, key)
  def attr(_, _), do: nil

  def tag(node), do: node["tag"]

  defp maybe_put_children(node, []), do: node
  defp maybe_put_children(node, children), do: Map.put(node, "children", children)
end
