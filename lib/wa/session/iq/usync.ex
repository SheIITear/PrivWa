defmodule WA.Session.IQ.USync do
  @moduledoc """
  `usync` IQ responses: contacts, status, business, devices, lid, username,
  text_status, picture and disappearing_mode protocols.
  """

  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Core.Accounts
  alias WA.Core.Store
  alias WA.Session.IQ
  alias WA.Session.Privacy
  alias WA.Session.IQ.Social
  @usync_phone_regex Regex.import(~r/^\+[1-9]\d{6,14}$/E)

  ## ── usync ───────────────────────────────────────────────────────────

  def response(state, node) do
    req_usync = Codec.child(node, "usync")

    attrs =
      %{"sid" => (req_usync && attr(req_usync, "sid")) || ""}
      |> maybe_attr("context", req_usync && attr(req_usync, "context"))
      |> maybe_attr("index", req_usync && attr(req_usync, "index"))
      |> maybe_attr("last", req_usync && attr(req_usync, "last"))
      |> maybe_attr("mode", req_usync && attr(req_usync, "mode"))

    result =
      Codec.node("result", %{}, [
        Codec.node("contact", %{"version" => "1"}),
        Codec.node("status", %{"version" => "1"}),
        Codec.node("business", %{"version" => "1"}),
        Codec.node("devices", %{"version" => "1"}),
        Codec.node("disappearing_mode", %{"version" => "1"}),
        Codec.node("lid", %{"version" => "1"}),
        Codec.node("username", %{"version" => "1"}),
        Codec.node("text_status", %{"version" => "1"}),
        Codec.node("picture", %{"version" => "1"})
      ])

    [result, Codec.node("list", %{}, usync_users(state, node))]
    |> then(&[Codec.node("usync", attrs, &1)])
  end

  defp usync_users(state, node) do
    usync = Codec.child(node, "usync")

    listed =
      case usync do
        nil -> []
        u -> Codec.child(u, "list") || %{"tag" => "list"}
      end
      |> Codec.children()
      |> Enum.filter(&(&1["tag"] == "user"))

    # Registration-time queries put the requested users in <side_list> (with
    # jid + pn_jid pairs) and leave <list> empty; answer both.
    sided =
      case usync do
        nil ->
          []

        u ->
          case Codec.child(u, "side_list") do
            nil -> []
            sl -> Codec.children(sl) |> Enum.filter(&(&1["tag"] == "user"))
          end
      end

    requested = usync_requested_protocols(node)
    requester = state.jid

    entries =
      (listed ++ sided)
      |> Enum.map(fn user ->
        jid_attr = attr(user, "jid") || ""
        # WA Web sometimes sends Wid strings like "+<digits>@c.us" as contact
        # content; strip any @domain suffix and normalize to "+<digits>".
        raw_phone = Codec.child_content(user, "contact")
        phone = normalize_usync_phone(raw_phone)

        cond do
          jid_attr != "" ->
            %{jid: jid_attr, phone: phone, invalid?: false}

          is_binary(phone) ->
            digits = WA.Core.Ids.digits_only(phone)
            %{jid: digits <> "@s.whatsapp.net", phone: phone, invalid?: false}

          is_binary(phone) ->
            %{jid: nil, phone: phone, invalid?: true}

          true ->
            %{jid: nil, phone: nil, invalid?: true}
        end
      end)
      |> Enum.uniq_by(fn e -> {e.jid || "", e.phone || ""} end)

    entries
    |> Enum.map(fn e ->
      jid = e.jid || ""
      account = if jid != "", do: usync_account(jid), else: nil
      lid_jid? = WA.Core.JID.lid?(jid)

      children =
        if account do
          device_nodes =
            for {idx, _d} <- Enum.sort(account.devices) do
              Codec.node("device", %{
                "id" => Integer.to_string(idx),
                "key-index" => Integer.to_string(idx)
              })
            end

          devices_children =
            [Codec.node("device-list", %{}, device_nodes)] ++
              List.wrap(IQ.key_index_list_node(account))

          username = Privacy.username(account.phone)

          contact_attrs =
            %{"type" => "in"}
            |> then(fn a -> if username, do: Map.put(a, "username", username), else: a end)

          contact_node =
            cond do
              lid_jid? ->
                Codec.node("contact", contact_attrs)

              is_binary(e.phone) ->
                Codec.bin_node("contact", contact_attrs, e.phone)

              true ->
                Codec.bin_node("contact", contact_attrs, account.phone <> "@s.whatsapp.net")
            end

          base = [
            contact_node,
            Codec.node("devices", %{}, devices_children)
          ]

          # PN queries also answer the LID mapping; LID queries are answered
          # with devices only (the requester already addresses by LID).
          base =
            if lid_jid? do
              base
            else
              [
                Codec.node("lid", %{"val" => Integer.to_string(account.lid_user) <> "@lid"})
                | base
              ]
            end

          # About text: the legacy `status` protocol (content text, `t` set
          # time, code="401" when hidden by privacy) and the modern
          # `text_status` protocol (attrs + optional <emoji>, or an <error>
          # child when hidden). Both honour the target's `status` privacy.
          status_visible? = Privacy.visible?(account.phone, "status", requester)
          status_text = Privacy.status_text(account.phone)
          status_ts = Privacy.status_ts(account.phone)

          base =
            if "status" in requested do
              if status_visible? do
                node =
                  Codec.bin_node(
                    "status",
                    %{"t" => Integer.to_string(status_ts)},
                    status_text || ""
                  )

                base ++ [node]
              else
                base ++ [Codec.node("status", %{"code" => "401"})]
              end
            else
              base
            end

          base =
            if "text_status" in requested do
              if status_visible? and is_binary(status_text) and status_text != "" do
                attrs = %{
                  "text" => status_text,
                  "ephemeral_duration_sec" => "0",
                  "last_update_time" => Integer.to_string(status_ts)
                }

                base ++ [Codec.node("text_status", attrs)]
              else
                if status_visible? do
                  base ++
                    [
                      Codec.node("text_status", %{
                        "ephemeral_duration_sec" => "0",
                        "last_update_time" => Integer.to_string(status_ts)
                      })
                    ]
                else
                  base ++
                    [
                      Codec.node("text_status", %{}, [
                        Codec.node("error", %{"code" => "401", "text" => "not-authorized"})
                      ])
                    ]
                end
              end
            else
              base
            end

          # Profile picture id, gated by the target's `profile` privacy.
          picture_visible? = Privacy.visible?(account.phone, "profile", requester)

          base =
            if "picture" in requested do
              if picture_visible? do
                case Store.get(:config, "profile_picture:" <> account.phone <> "@s.whatsapp.net") do
                  %{"id" => pic_id} when is_binary(pic_id) ->
                    base ++ [Codec.node("picture", %{"id" => Social.public_picture_id(pic_id)})]

                  _ ->
                    base ++ [Codec.node("picture", %{"id" => "0"})]
                end
              else
                base ++
                  [
                    Codec.node("picture", %{}, [
                      Codec.node("error", %{"code" => "401", "text" => "not-authorized"})
                    ])
                  ]
              end
            else
              base
            end

          # Presence of <business> marks the account as a business in WA Web,
          # so only emit it for accounts that actually have a business profile
          # (and then include a valid verified_name).
          biz =
            if "business" in requested,
              do: Store.get(:config, "business_profile:" <> account.phone),
              else: nil

          base =
            if is_map(biz) and map_size(biz) > 0 do
              base ++
                [
                  Codec.node("business", %{}, [
                    Codec.node("verified_name", %{"verified_level" => "low"}),
                    Codec.node("profile", %{}, [
                      Codec.node("aea_account_type", %{"value" => ""})
                    ])
                  ])
                ]
            else
              base
            end

          base =
            if "username" in requested and is_binary(username) do
              base ++ [Codec.bin_node("username", %{}, username)]
            else
              base
            end

          base =
            if "disappearing_mode" in requested do
              base ++
                [
                  Codec.node("disappearing_mode", %{
                    "duration" => Integer.to_string(Privacy.disappearing_seconds(account.phone)),
                    "t" => Integer.to_string(Privacy.status_ts(account.phone))
                  })
                ]
            else
              base
            end

          base
        else
          cond do
            e.invalid? and is_binary(e.phone) ->
              [Codec.bin_node("contact", %{"type" => "invalid"}, e.phone)]

            e.invalid? ->
              [Codec.node("contact", %{"type" => "invalid"})]

            is_binary(e.phone) ->
              [Codec.bin_node("contact", %{"type" => "out"}, e.phone)]

            true ->
              [Codec.node("contact", %{"type" => "out"})]
          end
        end

      user_attrs = if jid != "", do: %{"jid" => jid}, else: %{}
      Codec.node("user", user_attrs, children)
    end)
  end

  # E.164-shaped phone numbers: leading "+", no leading zero after it,
  # 7..15 digits total.
  defp valid_usync_phone?(phone), do: Regex.match?(@usync_phone_regex, phone)

  defp normalize_usync_phone(phone) when is_binary(phone) do
    local = phone |> String.split("@", parts: 2) |> hd()

    candidate =
      if String.starts_with?(local, "+"), do: local, else: "+" <> WA.Core.Ids.digits_only(local)

    if valid_usync_phone?(candidate), do: candidate, else: nil
  end

  defp normalize_usync_phone(_), do: nil

  defp usync_requested_protocols(node) do
    node
    |> Codec.child("usync")
    |> case do
      nil ->
        []

      usync ->
        case Codec.child(usync, "query") do
          nil -> []
          query -> Codec.children(query) |> Enum.map(& &1["tag"])
        end
    end
  end

  defp usync_account(jid) do
    case String.split(jid, "@", parts: 2) do
      [user, "lid"] -> Accounts.get_account_by_lid(user |> String.split(":") |> hd())
      [user, _server] -> Accounts.get_account(phone_part(user))
      [user] -> Accounts.get_account(phone_part(user))
    end
  end
end
