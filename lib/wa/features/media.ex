defmodule WA.Features.Media do

  alias WA.Core.Store

  @index :wa_media_index

  def put(path, bytes, meta \\ %{}) when is_binary(bytes) do
    ensure_index!()

    :ok = Store.put(:media, path, %{"bytes" => bytes, "meta" => meta, "size" => byte_size(bytes)})

    unless String.starts_with?(path, "#chunks:") do
      :ets.insert(@index, {path, byte_size(bytes)})
    end

    :ok
  end

  def get(path) do
    case Store.get(:media, path) do
      %{"bytes" => bytes} = entry -> {:ok, bytes, entry}
      _ -> :error
    end
  end

  def delete(path) do
    ensure_index!()
    :ets.delete(@index, path)
    Store.delete(:media, path)
  end

  @doc "Number of stored media blobs (excluding upload chunks), O(1)."
  def count do
    ensure_index!()
    :ets.info(@index, :size)
  end

  def list do
    ensure_index!()

    :ets.tab2list(@index)
    |> Enum.map(fn {path, size} -> %{path: path, size: size} end)
  end

  @doc """
  Build the in-memory path/size index once at startup (called by the
  application supervisor). Keeps `list/0` and `count/0` off the blob table.
  """
  def warm_index do
    ensure_index!()
    :ok
  end

  defp ensure_index! do
    if :ets.whereis(@index) == :undefined do
      # Serialize first initialization; concurrent callers may race on
      # :ets.new, so retry the lookup if another process won.
      try do
        :ets.new(@index, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true, decentralized_counters: true])
      rescue
        ArgumentError -> :ok
      end

      for {path, entry} <- Store.all(:media),
          not String.starts_with?(path, "#chunks:") do
        :ets.insert(@index, {path, entry["size"] || 0})
      end
    end

    :ok
  end

  def host_for_peer(peer_ip) when is_tuple(peer_ip) and tuple_size(peer_ip) == 4 do
    local? = match?({127, _, _, _}, peer_ip)

    cond do
      Application.get_env(:privwa, :media_host_force, false) ->
        configured_host()

      local? ->
        "127.0.0.1:" <> local_port()

      tunnel = Application.get_env(:privwa, :tunnel_host) ->
        tunnel

      Application.get_env(:privwa, :media_host_force, false) ->
        configured_host()

      true ->
        case local_ip_on_subnet(peer_ip) do
          nil -> configured_host()
          ip -> format_ip(ip) <> ":" <> configured_port()
        end
    end
  end

  def host_for_peer(_peer_ip) do
    if Application.get_env(:privwa, :media_host_force, false) do
      configured_host()
    else
      "127.0.0.1:" <> local_port()
    end
  end

  defp local_port, do: to_string(Application.get_env(:privwa, :https_port, 4443))

  def url_host_for_state(state) do
    peer_ip = state[:peer_ip]

    cond do
      Application.get_env(:privwa, :media_host_force, false) ->
        configured_host()

      # Mobile TCP sessions (peer_ip is an IP tuple): Android's
      # Mms4RouteSupplier.isAcceptableHostname only accepts hosts ending in
      # .whatsapp.net. Advertise mmg.whatsapp.net (covered by cert SAN too);
      # the client's native socket redirect forwards port 443 to the WAN mux.
      is_tuple(peer_ip) ->
        Application.get_env(:privwa, :mobile_media_host, "mmg.whatsapp.net")

      # WS companion sessions: advertise the same mmg.whatsapp.net host as mobile
      # primaries upload to. WA Web's MmsClientFormatDownloadUrl checks that the
      # media directPath URL hostname equals the media_conn hostname; mismatched
      # hosts (127.0.0.1 vs mmg.whatsapp.net) throw "malicious directPath". Our
      # web connector shim proxies *.whatsapp.net/mms/* requests to PrivWa.
      true ->
        Application.get_env(:privwa, :mobile_media_host, "mmg.whatsapp.net")
    end
  end

  def configured_host do
    Application.get_env(:privwa, :media_host, "127.0.0.1:4443")
  end

  def scheme do
    Application.get_env(:privwa, :public_scheme, "https")
  end

  @doc "Full URL for a media direct path on the advertised host."
  def url_for(host, direct_path) do
    scheme() <> "://" <> host <> direct_path
  end

  defp configured_port do
    case String.split(configured_host(), ":", parts: 2) do
      [_host, port] when port != "" -> port
      _ -> "4443"
    end
  end

  defp local_ip_on_subnet({a, b, c, d} = peer) do
    import Bitwise

    peer_int = (a <<< 24) + (b <<< 16) + (c <<< 8) + d

    case :inet.getif() do
      {:ok, interfaces} ->
        Enum.find_value(interfaces, fn
          # :inet.getif() entries are {ip, broadcast, netmask}
          {{ia, ib, ic, id} = ip, _broadcast, {ma, mb, mc, md}} ->
            ip_int = (ia <<< 24) + (ib <<< 16) + (ic <<< 8) + id
            mask_int = (ma <<< 24) + (mb <<< 16) + (mc <<< 8) + md

            if ip != peer and mask_int != 0 and
                 band(ip_int, mask_int) == band(peer_int, mask_int) do
              ip
            end

          _ ->
            nil
        end)

      _ ->
        nil
    end
  end

  defp format_ip({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
end
