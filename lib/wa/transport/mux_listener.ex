defmodule WA.Transport.MuxListener do
  @moduledoc """
  Single-port multiplexer: one TCP port serves HTTPS/WSS, plain HTTP and the
  raw WhatsApp mobile Noise transport, chosen by peeking the first bytes.

    * `0x16`                → TLS ClientHello  → https listener (Phoenix)
    * `WA<ver>\\x03`         → mobile Noise     → WA.Transport.TcpListener (5222)
    * anything else         → plain HTTP       → http listener (Phoenix)

  Enabled with `config :privwa, :mux_port` (env `WA_MUX_PORT`). Disabled
  otherwise. The mux is a dumb byte relay: it opens a local TCP connection to
  the real listener and forwards the peeked prefix plus everything after it.
  """

  use GenServer
  require Logger

  @active_n 64

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    case Application.get_env(:privwa, :mux_port) do
      nil ->
        Logger.info("Port mux disabled (:mux_port not set)")
        {:ok, %{lsock: nil}}

      port ->
        ip = Application.get_env(:privwa, :mux_ip, {0, 0, 0, 0})

        listen_opts = [:binary, packet: :raw, active: false, reuseaddr: true, ip: ip, backlog: 256]

        case :gen_tcp.listen(port, listen_opts) do
          {:ok, lsock} ->
            Logger.info("Port mux listening on #{format_ip(ip)}:#{port}")
            send(self(), :accept)
            {:ok, %{lsock: lsock}}

          {:error, reason} ->
            Logger.error("Port mux listen failed on #{format_ip(ip)}:#{port}: #{inspect(reason)}")
            {:ok, %{lsock: nil}}
        end
    end
  end

  @impl true
  def handle_info(:accept, %{lsock: nil} = state), do: {:noreply, state}

  def handle_info(:accept, %{lsock: lsock} = state) do
    case :gen_tcp.accept(lsock) do
      {:ok, sock} ->
        pid = spawn(fn -> handle_conn(sock) end)

        case :gen_tcp.controlling_process(sock, pid) do
          :ok -> :ok
          {:error, _} -> :gen_tcp.close(sock)
        end

        send(self(), :accept)
        {:noreply, state}

      {:error, reason} ->
        Logger.warning("Port mux accept error: #{inspect(reason)}")
        Process.send_after(self(), :accept, 200)
        {:noreply, state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp handle_conn(sock) do
    case read_prefix(sock, <<>>, 4, 5000) do
      {:ok, <<0x16, _::binary>> = p4} ->
        # Need 5 bytes for the full TLS record header to get the length.
        {:ok, <<0x16, 0x03, _minor, len_hi, len_lo>> = prefix} =
          read_prefix(sock, p4, 5, 5000)

        # TLS ClientHello: read the full record so we can log SNI, then relay
        # prefix + body together (never drop the consumed bytes).
        len = len_hi * 256 + len_lo
        rest = max(0, len - (byte_size(prefix) - 5))
        case :gen_tcp.recv(sock, rest, 2000) do
          {:ok, body} ->
            case extract_sni(prefix <> body) do
              name when is_binary(name) -> Logger.info("Port mux TLS SNI=#{name}")
              _ -> :ok
            end

            relay_with_body(sock, prefix, body, route(prefix))

          _ ->
            :gen_tcp.close(sock)
        end

      {:ok, prefix} ->
        relay(sock, prefix, route(prefix))

      _ ->
        :gen_tcp.close(sock)
    end
  end

  # Parse SNI (extension 0x0000) out of a TLS ClientHello handshake body.
  defp extract_sni(
         <<_::binary-size(9), _ver::size(16), _rand::binary-size(32),
           sid_len, _sid::binary-size(sid_len), cs_len::size(16), _cs::binary-size(cs_len),
           comp_len, _comp::binary-size(comp_len), _ext_total::size(16), ext::binary>>
       ),
       do: find_sni(ext)

  defp extract_sni(_), do: nil

  defp find_sni(<<0x00, 0x00, elen::size(16), body::binary-size(elen), _::binary>>) do
    case body do
      <<_listlen::size(16), 0x00, nlen::size(16), name::binary-size(nlen), _::binary>> -> name
      _ -> nil
    end
  end

  defp find_sni(<<_etype::size(16), elen::size(16), _body::binary-size(elen), rest::binary>>),
    do: find_sni(rest)

  defp find_sni(_), do: nil

  defp read_prefix(_sock, acc, n, _timeout) when byte_size(acc) >= n, do: {:ok, acc}

  defp read_prefix(sock, acc, n, timeout) do
    case :gen_tcp.recv(sock, n - byte_size(acc), timeout) do
      {:ok, data} -> read_prefix(sock, acc <> data, n, timeout)
      other -> other
    end
  end

  defp route(<<0x16, _::binary>>), do: Application.get_env(:privwa, :https_port, 4443)
  defp route(<<"WA", _ver, 0x03>>), do: Application.get_env(:privwa, :mobile_port, 5222)
  defp route(_), do: Application.get_env(:privwa, :http_port, 4000)

  defp relay(sock, prefix, target_port), do: relay_with_body(sock, prefix, <<>>, target_port)

  defp relay_with_body(sock, prefix, body, target_port) do
    case :gen_tcp.connect({127, 0, 0, 1}, target_port, [:binary, packet: :raw, active: false, nodelay: true]) do
      {:ok, upstream} ->
        :ok = :gen_tcp.send(upstream, prefix <> body)
        # Batch socket deliveries (active N) instead of re-arming after every
        # packet; fewer syscalls / messages on high-throughput streams.
        :ok = :inet.setopts(sock, active: @active_n, nodelay: true)
        :ok = :inet.setopts(upstream, active: @active_n)
        loop(sock, upstream)

      {:error, _reason} ->
        :gen_tcp.close(sock)
    end
  end

  defp loop(client, upstream) do
    receive do
      {:tcp, ^client, data} ->
        _ = :gen_tcp.send(upstream, data)
        loop(client, upstream)

      {:tcp, ^upstream, data} ->
        _ = :gen_tcp.send(client, data)
        loop(client, upstream)

      {:tcp_passive, ^client} ->
        _ = :inet.setopts(client, active: @active_n)
        loop(client, upstream)

      {:tcp_passive, ^upstream} ->
        _ = :inet.setopts(upstream, active: @active_n)
        loop(client, upstream)

      {:tcp_closed, ^client} ->
        :gen_tcp.close(upstream)

      {:tcp_closed, ^upstream} ->
        :gen_tcp.close(client)

      {:tcp_error, ^client, _} ->
        :gen_tcp.close(upstream)

      {:tcp_error, ^upstream, _} ->
        :gen_tcp.close(client)

      _other ->
        loop(client, upstream)
    end
  end

  defp format_ip({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_ip(other), do: inspect(other)
end
