defmodule WA.Session.IQ.AppStateSync do

  import WA.Session.Helpers
  alias WA.Core.Accounts
  alias WA.Codec
  alias WA.Core.Store
  @server_jid "s.whatsapp.net"
  @max_patches_per_collection 200

  def handle_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    children = Codec.children(node) || []
    sync_node = if child && child["tag"] == "sync", do: child, else: Codec.child(node, "sync")

    delete_all? =
      (child && child["tag"] == "delete_all_data") or
        Enum.any?(children, &(&1["tag"] == "delete_all_data")) or
        (is_map(sync_node) and Enum.any?(Codec.children(sync_node) || [], &(&1["tag"] == "delete_all_data")))

    if delete_all? do
      require Logger
      Logger.info("appstate delete_all_data from #{inspect(state.jid)} phone=#{inspect(phone)} — clearing stored collections")
      clear_collections(phone)
      {:ok, push_iq_result(state, node, [])}
    else
      do_handle_sync(state, node, child)
    end
  end

  defp do_handle_sync(state, node, child) do
    sync = if child && child["tag"] == "sync", do: child, else: Codec.child(node, "sync")

    collections =
      case sync do
        nil -> []
        s -> Codec.children(s) |> Enum.filter(&(&1["tag"] == "collection"))
      end

    if collections == [] do
      {:ok, push_iq_result(state, node, [])}
    else
      phone = state.phone || phone_part(state.jid || "")

      {state, result_children} =
        Enum.reduce(collections, {state, []}, fn col, {acc, out} ->
          name = attr(col, "name") || "regular"
          patch_nodes = Enum.filter(Codec.children(col), &(&1["tag"] in ["patch", "snapshot"]))
          require Logger

          Logger.info(
            "appstate sync iq jid=#{inspect(state.jid)} col=#{name} version=#{inspect(attr(col, "version"))} " <>
              "return_snapshot=#{inspect(attr(col, "return_snapshot"))} patch_nodes=#{length(patch_nodes)} " <>
              "kinds=#{inspect(Enum.map(patch_nodes, & &1["tag"]))} " <>
              "bytes=#{inspect(Enum.map(patch_nodes, fn n -> byte_size(node_bytes(n) || "") end))}"
          )

          if patch_nodes != [] do
            # Upload: store the opaque blobs, acknowledge with the new version.
            acc = store_collection(acc, phone, name, patch_nodes)
            stored = get_collection(phone, name)

            col_node =
              Codec.node("collection", %{
                "name" => name,
                "version" => Integer.to_string(stored_version(stored))
              })

            {acc, out ++ [col_node]}
          else
            # Fetch: a full sync (version 0 / return_snapshot) returns the
            # primary's stored opaque <snapshot> blob (if any) as a direct child
            # of <collection>, plus patches newer than its version. Incremental
            # syncs return just the patches after the requested version. The
            # server never decrypts either blob — the primary produced them.
            stored = get_collection(phone, name)
            requested = parse_int(attr(col, "version"), 0)
            return_snapshot? = attr(col, "return_snapshot") == "true" or requested == 0
            all_entries = patches_after(stored, 0)

            snapshot_entry =
              if return_snapshot? do
                Enum.find(all_entries, &(&1["kind"] == "snapshot"))
              else
                nil
              end

            after_version =
              case snapshot_entry do
                nil -> requested
                %{"version" => v} -> max(requested, v)
              end

            snapshot_node =
              case snapshot_entry do
                nil -> []
                %{"version" => v, "bytes" => b64} ->
                  [Codec.bin_node("snapshot", %{}, stamp_version(Base.decode64!(b64), v))]
              end

            # Full-sync bootstrap with no stored snapshot: delta patches from a
            # freshly-reset primary contain REMOVE mutations whose base state is
            # not in any patch/snapshot. Serving them to an empty companion fails
            # ltHash patch-MAC validation ("missing remove" -> ErrorFatal logout).
            # Returning <collection version=V> with no children makes WA Web's
            # collection applier complete cleanly at version V.
            non_critical? = name in ["regular", "regular_low", "regular_high"]
            skip_unanchored_patches? = non_critical? and return_snapshot? and is_nil(snapshot_entry)

            patch_nodes =
              if skip_unanchored_patches? do
                []
              else
                stored
                |> patches_after(after_version)
                |> Enum.filter(&(&1["kind"] != "snapshot"))
                |> Enum.map(fn p ->
                  kind = p["kind"] || "patch"
                  Codec.bin_node(kind, %{}, stamp_version(Base.decode64!(p["bytes"]), p["version"]))
                end)
              end

            patches_node =
              if patch_nodes == [], do: [], else: [Codec.node("patches", %{}, patch_nodes)]

            col_node =
              Codec.node(
                "collection",
                %{
                  "name" => name,
                  "version" => Integer.to_string(stored_version(stored))
                },
                snapshot_node ++ patches_node
              )

            {acc, out ++ [col_node]}
          end
        end)

      {:ok, push_iq_result(state, node, [Codec.node("sync", %{}, result_children)])}
    end
  end

  ## ── Storage ──────────────────────────────────────────────────────────

  defp collection_key(phone, name), do: "appstate:" <> phone <> ":" <> name

  defp clear_collections(phone) do
    prefix = "appstate:" <> phone <> ":"

    Store.all(:config)
    |> Enum.each(fn {key, _val} ->
      if is_binary(key) and String.starts_with?(key, prefix), do: Store.delete(:config, key)
    end)
  end

  defp get_collection(phone, name) do
    Store.get(:config, collection_key(phone, name)) || %{"version" => 0, "patches" => []}
  end

  defp stored_version(%{"version" => v}) when is_integer(v), do: v
  defp stored_version(_), do: 0

  defp patches_after(stored, requested) do
    (stored["patches"] || [])
    |> Enum.filter(fn p -> parse_int(p["version"], 0) > requested end)
    |> Enum.sort_by(fn p -> parse_int(p["version"], 0) end)
  end

  defp store_collection(state, phone, name, patch_nodes) do
    stored = get_collection(phone, name)
    current = stored_version(stored)

    {patches, latest} =
      Enum.reduce(patch_nodes, {stored["patches"] || [], current}, fn node, {acc, ver} ->
        bytes = node_bytes(node)

        if is_binary(bytes) and bytes != "" do
          kind = node["tag"]
          proto = if kind == "snapshot", do: "SyncdSnapshot", else: "SyncdPatch"
          embedded = syncd_version(proto, bytes, ver + 1)
          version = max(ver + 1, embedded)

          require Logger
          Logger.info("appstate store col=#{name} kind=#{kind} bytes=#{byte_size(bytes)} cur=#{ver} embedded=#{embedded} -> v=#{version}")

          entry = %{
            "version" => version,
            "kind" => kind,
            "bytes" => Base.encode64(bytes),
            "ts" => System.system_time(:second)
          }

          {acc ++ [entry], version}
        else
          {acc, ver}
        end
      end)

    patches =
      if length(patches) > @max_patches_per_collection do
        Enum.drop(patches, length(patches) - @max_patches_per_collection)
      else
        patches
      end

    :ok =
      Store.put(:config, collection_key(phone, name), %{
        "version" => latest,
        "patches" => patches
      })

    notify_server_sync(state, phone, name, latest)
  end

  defp stamp_version(bytes, version) do
    v = parse_int(version, 0)

    if v > 0 and not has_version_field?(bytes) do
      inner = <<0x08, varint(v)::binary>>
      <<0x0A, byte_size(inner), inner::binary, bytes::binary>>
    else
      bytes
    end
  end

  defp has_version_field?(bytes) do
    case Codec.decode_proto("SyncdPatch", bytes) do
      {:ok, %{"fields" => f}} when is_map(f) ->
        Map.has_key?(f, "version")

      _ ->
        case Codec.decode_proto("SyncdSnapshot", bytes) do
          {:ok, %{"fields" => f}} when is_map(f) -> Map.has_key?(f, "version")
          _ -> false
        end
    end
  end

  defp varint(n) when n < 0x80, do: <<n>>
  defp varint(n), do: <<rem(n, 0x80) + 0x80>> <> varint(div(n, 0x80))

  defp node_bytes(%{"content_b64" => b64}) when is_binary(b64) do
    case Base.decode64(b64) do
      {:ok, bin} -> bin
      :error -> nil
    end
  end

  defp node_bytes(%{"content" => c}) when is_binary(c), do: c
  defp node_bytes(_), do: nil

  # SyncdPatch/SyncdSnapshot field 1 = SyncdVersion { field 1: version varint }
  defp syncd_version(proto, bytes, fallback) do
    with {:ok, %{"fields" => fields}} <- Codec.decode_proto(proto, bytes),
         %{"wire" => "bytes", "value" => b64} when is_binary(b64) <- fields["version"],
         {:ok, inner} <- Base.decode64(b64),
         {:ok, %{"fields" => vfields}} <- Codec.decode_proto("SyncdVersion", inner),
         v when is_integer(v) <- varint_value(vfields["version"]) do
      v
    else
      _ -> fallback
    end
  end

  ## ── server_sync notification ─────────────────────────────────────────

  defp notify_server_sync(state, phone, name, version) do
    case Accounts.get_account(phone) do
      nil ->
        state

      account ->
        now = Integer.to_string(System.system_time(:second))

        Enum.reduce(account.devices || %{}, state, fn {idx, _device}, acc ->
          dev = Accounts.device_jid(phone, idx)

          if dev == state.jid do
            acc
          else
            notif =
              Codec.node(
                "notification",
                %{
                  "id" => "sync-" <> random_suffix(),
                  "type" => "server_sync",
                  "from" => @server_jid,
                  "to" => dev,
                  "t" => now
                },
                [
                  Codec.node("collection", %{
                    "name" => name,
                    "version" => Integer.to_string(version)
                  })
                ]
              )

            {:ok, acc} = deliver_one(acc, notif, dev)
            acc
          end
        end)
    end
  end
end
