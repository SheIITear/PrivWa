defmodule PrivWa.Application do
  @moduledoc false

  use Application
  require Logger

  @impl true
  def start(_type, _args) do
    children = [
      {Phoenix.PubSub, name: WA.PubSub},
      WA.Core.Store,
      WA.Features.Webhook,
      WA.Core.Telemetry,
      WA.Core.LogRing,
      WA.Codec.Supervisor,
      WA.Core.Accounts,
      WA.Features.Groups,
      WA.Features.Pairing,
      {Task.Supervisor, name: WA.TaskSupervisor},
      {Registry, keys: :unique, name: WA.SessionRegistry, partitions: System.schedulers_online()},
      {DynamicSupervisor, name: WA.SessionSupervisor, strategy: :one_for_one},
      WA.Transport.TcpListener,
      PrivWaWeb.Endpoint,
      WA.Transport.MuxListener,
      WA.Transport.Tunnel
    ]

    opts = [strategy: :one_for_one, name: PrivWa.Supervisor]

    case Supervisor.start_link(children, opts) do
      {:ok, pid} ->
        # The local Noise CA / server static key is generated lazily once and
        # persisted; the Nim codec (already started) provides XEdDSA.
        WA.Core.Crypto.ensure!()
        WA.Features.Media.warm_index()
        Logger.info("Noise CA ready (root public #{WA.Core.Crypto.root_public_hex()})")
        {:ok, pid}

      error ->
        error
    end
  end

  @impl true
  def config_change(changed, _new, removed) do
    PrivWaWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
