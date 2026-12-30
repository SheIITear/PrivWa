defmodule WA.Features.Stats do

  alias WA.Features.Pairing

  alias WA.Core.Telemetry
  @doc "Snapshot map of connections, bandwidth, message rate, codec latencies and pairing state."
  def summary do
    s = Telemetry.summary()
    pairings = Pairing.list_pending()

    %{
      connections: s.active_connections,
      connected_jids: Telemetry.connected_jids(),
      rx_kbps: s.rx_kbps,
      tx_kbps: s.tx_kbps,
      rx_total: s.rx_total,
      tx_total: s.tx_total,
      total_bytes: s.total_bytes,
      msg_total: s.msg_total,
      msg_per_sec: s.msg_per_sec,
      codec_p50_us: s.codec_p50_us,
      codec_p95_us: s.codec_p95_us,
      codec_total: s.codec_total,
      codec_errors: s.codec_errors,
      uptime_ms: s.uptime_ms,
      groups: WA.Features.Groups.count(),
      media_blobs: WA.Features.Media.count(),
      pairing_codes:
        Enum.map(pairings, fn p ->
          %{jid: p.phone_jid, ref_id: p.ref_id, status: p.status, platform: p.platform}
        end),
    }
  end

  @doc "Print a formatted snapshot to stdout."
  def print_summary do
    s = summary()

    IO.puts([
      "\e[1m── PrivWa ──\e[0m\n",
      "  connections : \e[32m#{s.connections}\e[0m  #{Enum.join(s.connected_jids, ", ")}\n",
      "  bandwidth   : rx #{fmt(s.rx_kbps)} KB/s  tx #{fmt(s.tx_kbps)} KB/s  (total #{fmt(s.total_bytes / 1024)} KB)\n",
      "  messages    : #{s.msg_total} total  #{fmt(s.msg_per_sec)}/s\n",
      "  codec       : p50 #{s.codec_p50_us} µs  p95 #{s.codec_p95_us} µs  (#{s.codec_total} ops, #{s.codec_errors} err)\n",
      "  groups      : #{s.groups}  media blobs: #{s.media_blobs}\n",
      "  uptime      : #{fmt(s.uptime_ms / 1000)} s\n"
    ])

    if s.pairing_codes == [] do
      IO.puts("  pairing codes: none pending")
    else
      IO.puts("  \e[1;33m[PAIRING]\e[0m pending link-code requests:")

      for p <- s.pairing_codes do
        IO.puts("    #{p.jid}  ref=#{p.ref_id}  status=#{p.status}")
      end
    end

    :ok
  end

  @doc "Live terminal dashboard; refreshes every `interval_ms` milliseconds."
  def watch(interval_ms \\ 1000) when is_integer(interval_ms) and interval_ms > 0 do
    watch_loop(interval_ms)
  end

  defp watch_loop(interval_ms) do
    IO.write("\e[2J\e[H")
    print_summary()
    Process.sleep(interval_ms)
    watch_loop(interval_ms)
  end

  defp fmt(n) when is_float(n), do: :erlang.float_to_binary(n, decimals: 1)
  defp fmt(n), do: to_string(n)
end
