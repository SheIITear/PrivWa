defmodule WA.Features.Webhook do
  @moduledoc """
  Optional outbound webhook: when a URL is configured, every recorded
  `message` stanza is POSTed as JSON (fire-and-forget, short timeout).

  Configure with `POST /api/webhook {"url": "http://…"}` (empty clears) or
  the dashboard field. The URL is persisted in the `:config` DETS table and
  cached in `:persistent_term` so `notify/1` is cheap on the hot path.
  """

  use GenServer
  require Logger
  alias WA.Core.Store

  @key "webhook_url"
  @pt_key {__MODULE__, :url}

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  @doc "Current webhook URL (\"\" when disabled)."
  def url, do: :persistent_term.get(@pt_key, "")

  @doc "Set (or clear, with \"\") the webhook URL."
  def set_url(url) when is_binary(url), do: GenServer.call(__MODULE__, {:set_url, String.trim(url)})

  @doc "Fire-and-forget notification for a recorded stanza (messages only)."
  def notify(entry) do
    url = url()

    if is_binary(url) and url != "" and entry[:tag] == "message" do
      payload =
        JSON.encode!(%{
          event: "message",
          seq: entry[:seq],
          timestamp: entry[:timestamp],
          direction: entry[:dir],
          jid: entry[:jid],
          type: entry[:type],
          bytes: entry[:bytes],
          codec_us: entry[:codec_us],
          node: entry[:node]
        })

      Task.Supervisor.start_child(WA.TaskSupervisor, fn -> post(url, payload) end)
    end

    :ok
  end

  defp post(url, payload) do
    request =
      {String.to_charlist(url), [{~c"content-type", ~c"application/json"}], ~c"application/json", payload}

    http_opts = [timeout: 2000, connect_timeout: 1500]

    case :httpc.request(:post, request, http_opts, []) do
      {:ok, _} -> :ok
      {:error, reason} -> Logger.debug("webhook POST failed: #{inspect(reason)}")
    end
  rescue
    e -> Logger.debug("webhook error: #{inspect(e)}")
  end

  @impl true
  def init(:ok) do
    url = Store.get(:config, @key) || System.get_env("WA_WEBHOOK_URL") || ""
    :persistent_term.put(@pt_key, url)
    {:ok, %{url: url}}
  end

  @impl true
  def handle_call({:set_url, url}, _from, state) do
    :ok = Store.put(:config, @key, url)
    :persistent_term.put(@pt_key, url)
    {:reply, :ok, %{state | url: url}}
  end
end
