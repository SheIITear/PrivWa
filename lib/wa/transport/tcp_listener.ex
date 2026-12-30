defmodule WA.Transport.TcpListener do

  use GenServer
  require Logger

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    if Application.get_env(:privwa, :mobile_tcp, true) do
      port = Application.get_env(:privwa, :mobile_port, 5222)
      ip = Application.get_env(:privwa, :mobile_ip, {127, 0, 0, 1})

      listen_opts = [:binary, packet: :raw, active: false, reuseaddr: true, ip: ip, backlog: 128]

      case :gen_tcp.listen(port, listen_opts) do
        {:ok, lsock} ->
          Logger.info("Mobile TCP listener on #{format_ip(ip)}:#{port}")
          send(self(), :accept)
          {:ok, %{lsock: lsock, port: port}}

        {:error, reason} ->
          Logger.error("Mobile TCP listen failed on #{format_ip(ip)}:#{port}: #{inspect(reason)}")
          {:stop, {:listen_failed, reason}}
      end
    else
      Logger.info("Mobile TCP listener disabled (:mobile_tcp = false)")
      {:ok, %{lsock: nil, port: nil}}
    end
  end

  @impl true
  def handle_info(:accept, %{lsock: nil} = state), do: {:noreply, state}

  def handle_info(:accept, %{lsock: lsock} = state) do
    case :gen_tcp.accept(lsock) do
      {:ok, sock} ->
        pid = spawn(fn -> WA.Transport.TcpConnection.run(sock) end)

        case :gen_tcp.controlling_process(sock, pid) do
          :ok -> :ok
          {:error, _} -> :gen_tcp.close(sock)
        end

        send(self(), :accept)
        {:noreply, state}

      {:error, reason} ->
        Logger.warning("Mobile TCP accept error: #{inspect(reason)}")
        Process.send_after(self(), :accept, 200)
        {:noreply, state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp format_ip({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_ip(other), do: inspect(other)
end

defmodule WA.Transport.TcpConnection do
  @moduledoc """
  Per-socket process for the mobile TCP transport. It owns the TCP socket and
  a `WA.Session` GenServer (same contract as `WA.Transport.WS`): socket bytes are
  forwarded to the session, session `{:push, frame}` messages are written back
  to the socket, and either side closing tears the other down.
  """

  require Logger

  def run(sock) do
    peer_ip =
      case :inet.peername(sock) do
        {:ok, {ip, _port}} -> ip
        _ -> nil
      end

    case DynamicSupervisor.start_child(WA.SessionSupervisor, {WA.Session, ws: self(), peer_ip: peer_ip}) do
      {:ok, session} ->
        ref = Process.monitor(session)
        Logger.info("TCP: session started (#{inspect(session)})")
        :inet.setopts(sock, active: :once)
        loop(sock, session, ref)

      {:error, reason} ->
        Logger.error("TCP: failed to start session: #{inspect(reason)}")
        :gen_tcp.close(sock)
    end
  end

  defp loop(sock, session, ref) do
    receive do
      {:tcp, ^sock, data} ->
        WA.Session.ws_binary(session, data)
        :inet.setopts(sock, active: :once)
        loop(sock, session, ref)

      {:tcp_closed, ^sock} ->
        # Session monitors this process and stops on exit.
        :gen_tcp.close(sock)
        :ok

      {:tcp_error, ^sock, reason} ->
        Logger.debug("TCP: socket error #{inspect(reason)}")
        :gen_tcp.close(sock)
        :ok

      {:push, frame} ->
        _ = :gen_tcp.send(sock, frame)
        loop(sock, session, ref)

      {:DOWN, ^ref, :process, ^session, _reason} ->
        :gen_tcp.close(sock)
        :ok

      _other ->
        loop(sock, session, ref)
    end
  end
end
