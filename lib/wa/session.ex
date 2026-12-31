defmodule WA.Session do
  # One session per WebSocket connection: never restart. A normal stop (e.g.
  # after pair-device-sign) must not consume DynamicSupervisor restart budget
  # or the supervisor would take every other live session down with it.
  use GenServer, restart: :temporary
  require Logger

  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Noise
  alias WA.Core.Store
  alias WA.Core.Telemetry
  alias WA.Session.Dispatch
  alias WA.Session.LinkCode
  alias WA.Session.Login
  alias WA.Session.Presence
  alias WA.Session.Routing
  @server_jid "s.whatsapp.net"
  @prologue <<0x57, 0x41, 0x06, 0x03>>
  @wa_header <<0x57, 0x41, 0x06, 0x03>>
  @prologue_v5 <<0x57, 0x41, 0x05, 0x03>>
  @wa_header_v5 <<0x57, 0x41, 0x05, 0x03>>
  @frame_max 16_777_216
  @keepalive_ms 30_000

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts)
  end

  ## ── Public API (used by WA.Transport.WS and WA.Features.Pairing) ─────────────────────────

  def ws_binary(pid, data), do: GenServer.cast(pid, {:ws_binary, data})
  def deliver(pid, node), do: GenServer.cast(pid, {:deliver, node})

  @doc """
  Build a simple `<message>` node from params (used by `POST /api/inject` and
  the dashboard injector form): `to`, optional `from`, `type`, `text`, `id`.
  """
  def inject_message_node(params) do
    %{
      "tag" => "message",
      "attrs" => %{
        "id" =>
          to_string(
            params["id"] || "inject-" <> Integer.to_string(System.unique_integer([:positive]))
          ),
        "from" => to_string(params["from"] || "inject@s.whatsapp.net"),
        "to" => to_string(params["to"] || ""),
        "type" => to_string(params["type"] || "text"),
        "t" => Integer.to_string(System.system_time(:second))
      },
      "children" =>
        if(is_binary(params["text"]),
          do: [%{"tag" => "body", "attrs" => %{}, "content" => params["text"]}],
          else: []
        )
    }
  end

  @doc """
  Inject a stanza towards a JID (automation/tests): delivered to a connected
  session when online, otherwise queued in DETS for the next login.
  """
  def inject(jid, node) when is_binary(jid) and is_map(node) do
    pids =
      Registry.lookup(WA.SessionRegistry, {:jid, jid})
      |> Enum.map(&elem(&1, 0))

    case pids do
      [pid | _] ->
        deliver(pid, node)
        %{delivered: true, queued: false, jid: jid}

      [] ->
        _size = Store.enqueue(jid, node)
        %{delivered: false, queued: true, jid: jid}
    end
  end

  ## ── Init / teardown ──────────────────────────────────────────────────

  @impl true
  def init(opts) do
    ws = Keyword.fetch!(opts, :ws)
    peer_ip = Keyword.get(opts, :peer_ip)
    conn_id = System.unique_integer([:positive, :monotonic])

    {:ok, _} = Registry.register(WA.SessionRegistry, {:conn, conn_id}, nil)
    Process.monitor(ws)

    state = %{
      ws: ws,
      peer_ip: peer_ip,
      conn_id: conn_id,
      buffer: <<>>,
      header_stripped: false,
      prologue: @prologue,
      cert_mode: :web,
      stage: :hello,
      noise_server: nil,
      noise_client_static: nil,
      transport: nil,
      jid: nil,
      lid: nil,
      phone: nil,
      push_name: nil,
      pair_ref: nil,
      pair_device_jid: nil,
      identity_pending: nil,
      pending_pair_success_id: nil,
      pending_dms: [],
      offline_complete_sent: false,
      client_payload: nil
    }

    {:ok, state}
  end

  @impl true
  def handle_cast({:ws_binary, data}, state), do: ingest(state, data)

  def handle_cast({:deliver, node}, state) when state.stage == :ready do
    {:noreply, push_out(state, node)}
  end

  def handle_cast({:deliver, node}, state) do
    # Not ready (handshake restarted?) — requeue.
    if state.jid, do: Store.enqueue(state.jid, node)
    {:noreply, state}
  end

  def handle_cast(:kick, state) do
    Logger.info("Session #{state.conn_id}: kicked by admin for #{state.jid}")
    {:stop, :normal, state}
  end

  def handle_cast(:replaced, state) do
    Logger.info("Session #{state.conn_id}: replaced by a newer connection for #{state.jid}")

    error =
      %{
        "tag" => "stream:error",
        "attrs" => %{},
        "children" => [Codec.node("conflict", %{"type" => "replaced"})]
      }

    state = push_out(state, error)
    Process.send_after(self(), :close_replaced, 100)
    {:noreply, state}
  end

  def handle_info(:close_replaced, state) do
    {:stop, :normal, state}
  end

  @impl true
  def handle_info({:pairing_approved, ref, wrapped_primary_eph, primary_identity_pub}, state) do
    id = "notif-" <> random_suffix()

    notification =
      Codec.node(
        "notification",
        %{
          "id" => id,
          "from" => @server_jid,
          "type" => "link_code_companion_reg",
          "t" => Integer.to_string(System.system_time(:second))
        },
        [
          Codec.node("link_code_companion_reg", %{"stage" => "primary_hello"}, [
            bin_node("link_code_pairing_wrapped_primary_ephemeral_pub", wrapped_primary_eph),
            bin_node("primary_identity_pub", primary_identity_pub),
            bin_node("link_code_pairing_ref", ref)
          ])
        ]
      )

    Logger.info("Session #{state.conn_id}: primary_hello pushed for pairing #{short_ref(ref)}")
    {:noreply, push_out(state, notification)}
  end

  # A primary-driven pairing completed: the primary uploaded <pair-device>;
  # push pair-success to this (companion) session and remember the new device.
  def handle_info({:primary_pair_success, device, container}, state) do
    ps_id = "ps-" <> random_suffix()
    pair_success = LinkCode.pair_success_node(ps_id, device, container)

    Logger.info("Session #{state.conn_id}: pair-success issued by primary for #{device["jid"]}")

    state =
      push_out(
        %{state | pending_pair_success_id: ps_id, pair_device_jid: device["jid"]},
        pair_success
      )

    WA.Core.Devices.notify_added(device)
    {:noreply, state}
  end

  def handle_info({:close_after_pair, from_jid}, state) do
    Logger.info("Session #{state.conn_id}: closing after pair-device-sign from #{from_jid}")
    state = push_out(state, Codec.node("stream:error", %{"code" => "515"}, []))
    {:stop, :normal, state}
  end

  # SKDM conversion window elapsed without a group message: deliver the
  # buffered 1:1 message normally.
  def handle_info({:flush_pending_dm, ref}, state) do
    case Enum.find(state.pending_dms, &(&1.ref == ref)) do
      nil ->
        {:noreply, state}

      entry ->
        state = %{state | pending_dms: List.delete(state.pending_dms, entry)}
        {:noreply, Routing.deliver_pending_dm(state, entry)}
    end
  end

  def handle_info(:keepalive, %{stage: :ready} = state) do
    Process.send_after(self(), :keepalive, @keepalive_ms)

    # XMPP ping: clients answer `<iq type="result" to="s.whatsapp.net">`. WA Web
    # only handles `xmlns="urn:xmpp:ping"` here (a `w:p` ping is rejected).
    ping =
      Codec.node("iq", %{
        "id" => "ping-" <> random_suffix(),
        "type" => "get",
        "xmlns" => "urn:xmpp:ping",
        "from" => @server_jid,
        "to" => state.jid || @server_jid
      })

    {:noreply, push_out(state, ping)}
  end

  def handle_info(:keepalive, state), do: {:noreply, state}

  def handle_info({:DOWN, _, :process, _pid, _reason}, state) do
    # The WebSocket went away.
    {:stop, :normal, state}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(reason, state) do
    Logger.debug("Session #{state.conn_id}: terminate #{inspect(reason)}")

    if state.jid do
      owns? =
        Registry.lookup(WA.SessionRegistry, {:jid, state.jid})
        |> Enum.any?(fn {pid, _} -> pid == self() end)

      if owns? do
        Telemetry.connection_down(state.jid)
        Presence.broadcast_presence_unavailable(state)
      end

      Registry.unregister(WA.SessionRegistry, {:jid, state.jid})
      if state.lid, do: Registry.unregister(WA.SessionRegistry, {:jid, state.lid})
    end

    :ok
  end

  # A companion device answers to both its phone-number JID and its LID JID
  # (messages may be addressed in either domain).
  def register_jid(jid) do
    case Registry.register(WA.SessionRegistry, {:jid, jid}, nil) do
      {:ok, _} ->
        :ok

      {:error, {:already_registered, pid}} when pid != self() ->
        # Take the key over from a stale/replaced session so lookups
        # (primary_session_pid, message routing) always reach the live socket.
        Registry.unregister_match(WA.SessionRegistry, {:jid, jid}, nil)

        case Registry.register(WA.SessionRegistry, {:jid, jid}, nil) do
          {:ok, _} -> :ok
          _ -> :ok
        end
    end
  end

  ## ── Frame ingestion ──────────────────────────────────────────────────

  # WA framing: [WA header once][3-byte BE length][payload]….
  defp ingest(state, data) do
    case ingest_frames(state, state.buffer <> data) do
      {:ok, state} -> {:noreply, state}
      {:stop, state} -> {:stop, :normal, state}
    end
  end

  defp ingest_frames(%{header_stripped: false} = state, data) when byte_size(data) < 4 do
    {:ok, %{state | buffer: data}}
  end

  defp ingest_frames(%{header_stripped: false} = state, data) do
    case data do
      <<@wa_header, rest::binary>> ->
        ingest_frames(
          %{state | header_stripped: true, buffer: <<>>, prologue: @prologue, cert_mode: :web},
          rest
        )

      <<@wa_header_v5, rest::binary>> ->
        ingest_frames(
          %{
            state
            | header_stripped: true,
              buffer: <<>>,
              prologue: @prologue_v5,
              cert_mode: :mobile_flat
          },
          rest
        )

      other ->
        ingest_frames(%{state | header_stripped: true, buffer: <<>>}, other)
    end
  end

  defp ingest_frames(state, <<>>), do: {:ok, %{state | buffer: <<>>}}

  defp ingest_frames(state, data) do
    case data do
      <<len::24-big, rest::binary>> when len <= @frame_max and byte_size(rest) >= len ->
        <<payload::binary-size(^len), remaining::binary>> = rest

        case frame(state, payload) do
          {:ok, state} -> ingest_frames(%{state | buffer: <<>>}, remaining)
          {:stop, state} -> {:stop, state}
        end

      <<len::24-big, _::binary>> when len > @frame_max ->
        Logger.error("Session #{state.conn_id}: frame too large (#{len})")
        {:stop, %{state | buffer: <<>>}}

      _ ->
        {:ok, %{state | buffer: data}}
    end
  end

  ## ── Per-frame protocol handling ──────────────────────────────────────

  # First frame: ClientHello
  defp frame(%{stage: :hello} = state, payload) do
    server = Noise.Server.new(WA.Core.Crypto.server_config(state.cert_mode))

    case Noise.Server.handle_client_hello(payload, server, state.prologue) do
      {:ok, server_hello, %{mode: :ik} = srv} ->
        transport = Noise.split(srv.handshake)

        state =
          %{
            state
            | stage: :ready,
              transport: transport,
              noise_server: srv,
              noise_client_static: srv.client_static_pub
          }
          |> push_frame(server_hello)

        Logger.info("Session #{state.conn_id}: Noise IK resumed")
        Login.handle_client_payload(state, srv.client_payload)

      {:ok, server_hello, srv} ->
        # XX or XXfallback: await ClientFinish.
        state = push_frame(%{state | stage: :await_finish, noise_server: srv}, server_hello)

        Logger.info(
          "Session #{state.conn_id}: Noise #{srv.mode} ServerHello sent (cert_mode=#{state.cert_mode}, hello_bytes=#{byte_size(payload)})"
        )

        {:ok, state}

      {:error, reason} ->
        Logger.error("Session #{state.conn_id}: ClientHello failed: #{inspect(reason)}")
        {:stop, state}
    end
  end

  # Second frame (XX/XXfallback): ClientFinish
  defp frame(%{stage: :await_finish} = state, payload) do
    case Noise.Server.handle_client_finish(payload, state.noise_server) do
      {:ok, transport, client_payload, srv} ->
        Logger.info("Session #{state.conn_id}: Noise handshake complete")

        state = %{
          state
          | stage: :ready,
            transport: transport,
            noise_client_static: srv.client_static_pub
        }

        Login.handle_client_payload(state, client_payload)

      {:error, reason} ->
        Logger.error("Session #{state.conn_id}: ClientFinish failed: #{inspect(reason)}")
        {:stop, state}
    end
  end

  # Transport frames: decrypt and decode the WABinary node.
  defp frame(%{stage: :ready} = state, payload) do
    case Noise.transport_decrypt(state.transport, payload) do
      {:ok, plaintext, transport} ->
        {decode_result, us} = Codec.decode_node_timed(plaintext)

        case decode_result do
          {:ok, node} ->
            state =
              %{state | transport: transport}
              |> record(:in, node, codec_us: us, bytes: byte_size(plaintext))

            Dispatch.handle_node(state, node)

          {:error, reason} ->
            Logger.error("Session #{state.conn_id}: node decode failed: #{inspect(reason)}")
            {:ok, %{state | transport: transport}}
        end

      {:error, transport} ->
        Logger.warning("Session #{state.conn_id}: transport frame decrypt failed")
        {:ok, %{state | transport: transport}}
    end
  end
end
