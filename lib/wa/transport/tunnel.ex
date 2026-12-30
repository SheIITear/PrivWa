defmodule WA.Transport.Tunnel do

  use GenServer
  require Logger

  @default_poll_ms 5_000

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  @impl true
  def init(:ok) do
    apis = split_env("WA_NGROK_API")
    file = System.get_env("WA_TUNNEL_FILE")

    file =
      case file do
        nil -> nil
        "" -> nil
        path -> path
      end

    if apis == [] and file == nil do
      Logger.info("Tunnel discovery disabled (WA_NGROK_API / WA_TUNNEL_FILE not set)")
      {:ok, %{apis: [], file: nil, host: nil}}
    else
      Logger.info("Tunnel discovery polling apis=#{inspect(apis)} file=#{inspect(file)}")
      send(self(), :poll)
      {:ok, %{apis: apis, file: file, host: nil}}
    end
  end

  @impl true
  def handle_info(:poll, state) do
    found = Enum.find_value(state.apis, &fetch_ngrok/1) || read_file(state.file)

    state =
      case found do
        nil ->
          # Keep the last known endpoint: the tunnel agent may briefly restart
          # or its local API may be unreachable for a moment.
          state

        host when host == state.host ->
          state

        host ->
          Application.put_env(:privwa, :tunnel_host, host)
          Application.put_env(:privwa, :media_host, host)
          Logger.info("Tunnel endpoint: #{host}")
          %{state | host: host}
      end

    Process.send_after(self(), :poll, poll_ms())
    {:noreply, state}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp split_env(name) do
    case System.get_env(name) do
      nil -> []
      "" -> []
      list -> list |> String.split(",", trim: true) |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))
    end
  end

  defp poll_ms do
    case Integer.parse(System.get_env("WA_NGROK_POLL_MS") || "") do
      {ms, _} when ms >= 1000 -> ms
      _ -> @default_poll_ms
    end
  end

  defp fetch_ngrok(base) do
    url = String.trim_trailing(base, "/") <> "/api/tunnels"

    case :httpc.request(
           :get,
           {String.to_charlist(url), []},
           [timeout: 3000, connect_timeout: 2000],
           body_format: :binary
         ) do
      {:ok, {{_, 200, _}, _headers, body}} ->
        case JSON.decode(body) do
          {:ok, %{"tunnels" => tunnels}} when is_list(tunnels) ->
            Enum.find_value(tunnels, fn
              %{"public_url" => "tcp://" <> host_port} -> normalize(host_port)
              _ -> nil
            end)

          _ ->
            nil
        end

      _ ->
        nil
    end
  end

  defp read_file(nil), do: nil

  defp read_file(path) do
    case File.read(path) do
      {:ok, contents} -> normalize(contents)
      _ -> nil
    end
  end

  defp normalize(host_port) do
    host_port = host_port |> String.trim() |> String.trim_trailing("/")

    case String.split(host_port, ":", parts: 2) do
      [host, port] when host != "" and port != "" ->
        case Integer.parse(port) do
          {n, ""} when n > 0 and n < 65_536 -> host <> ":" <> port
          _ -> nil
        end

      _ ->
        nil
    end
  end
end
