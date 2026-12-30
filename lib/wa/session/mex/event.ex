defmodule WA.Session.MEX.Event do
  @moduledoc """
  MEX "Sharable Events" operations (event create/get/update/delete/list/RSVP/
  invite links). Events are stored per event id in the config table.
  """

  alias WA.Core.Store

  @ids %{
    create: "29484204027929542",
    get: "29363136090034427",
    update: "40284114741201878",
    delete: "28495617843470831",
    list: "30010296588553636",
    rsvp: "29227982660226602",
    add_invitations: "29676492058651227",
    remove_invitations: "29314053574925399",
    join_link: "29516190414667747",
    leave: "40086372971011214",
    link_get: "29279192645010802",
    link_invalidate: "40073877888927531",
    link_rotate: "29967378199535556",
    link_preview: "40333290082982887",
    reconcile: "26914147061616374",
    place_search: "29474105825541283",
    preset_covers: "28576224488725983",
    guest_joined: "29513946181560749"
  }

  def mex_dispatch(query_id, vars, state) do
    cond do
      query_id == @ids.create -> create(vars, state)
      query_id == @ids.get -> get(vars, state)
      query_id == @ids.update -> update(vars, state)
      query_id == @ids.delete -> delete(vars)
      query_id == @ids.list -> list(vars, state)
      query_id == @ids.rsvp -> rsvp(vars, state)
      query_id == @ids.add_invitations -> add_invitations(vars, state)
      query_id == @ids.remove_invitations -> remove_invitations(vars, state)
      query_id == @ids.join_link -> join_link(vars, state)
      query_id == @ids.leave -> leave(vars, state)
      query_id == @ids.link_get -> link_get(vars, :get)
      query_id == @ids.link_rotate -> link_get(vars, :rotate)
      query_id == @ids.link_invalidate -> link_invalidate(vars)
      query_id == @ids.link_preview -> link_preview(vars)
      query_id == @ids.reconcile -> %{"xwa_event_validate_cached_event_ids" => %{"retained_event_ids" => ""}}
      query_id == @ids.place_search -> %{"whatsapp_maps_typeahead" => %{"items" => []}}
      query_id == @ids.preset_covers -> %{"xwa_event_list_preset_cover_images" => %{"preset_images" => []}}
      query_id == @ids.guest_joined -> guest_joined(vars)
      true -> nil
    end
  end

  ## ── CRUD ──────────────────────────────────────────────────────────────

  defp create(vars, state) do
    input = parse_map(vars["input"]) || %{}
    now = System.system_time(:second)
    id = "EVT-" <> Base.encode16(:crypto.strong_rand_bytes(8), case: :upper)
    event = base_event(input, id, now, state)
    :ok = Store.put(:config, event_key(id), event)
    %{"xwa_event_create" => %{"privacy_aware_event" => event_json(event)}}
  end

  defp get(vars, state) do
    event = find_event(vars)

    case event do
      nil ->
        %{"xwa_event_get" => %{}}

      ev ->
        %{
          "xwa_event_get" => %{
            "is_event_metadata_unchanged" => false,
            "is_invitation_metadata_unchanged" => false,
            "privacy_aware_event" => event_json(ev),
            "privacy_aware_invitation" => invitation_json(ev),
            "privacy_aware_my_invitation" => %{
              "__typename" => "XWA2EventMyInvitation",
              "rsvp_status" => rsvp_of(ev, state.jid)
            }
          }
        }
    end
  end

  defp update(vars, state) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        %{"xwa_event_update" => %{}}

      ev ->
        updated = apply_fields(ev, input) |> Map.put("updated_ts", System.system_time(:second))
        :ok = Store.put(:config, event_key(ev["id"]), updated)
        _ = state
        %{"xwa_event_update" => %{"privacy_aware_event" => event_json(updated)}}
    end
  end

  defp delete(vars) do
    case find_event(vars) do
      nil -> %{"xwa_event_delete" => %{"success" => "false"}}
      ev ->
        Store.delete(:config, event_key(ev["id"]))
        %{"xwa_event_delete" => %{"success" => "true"}}
    end
  end

  defp list(vars, state) do
    input = parse_map(vars["input"]) || %{}
    owner = input["jid"] || input["creator_lid"] || state.jid || ""
    _ = owner

    events = all_events()

    %{
      "xwa_event_list" => %{
        "past" => [],
        "upcoming" =>
          Enum.map(events, fn ev ->
            %{
              "privacy_aware_event" => event_json(ev),
              "privacy_aware_invitation" => invitation_json(ev),
              "privacy_aware_my_invitation" => %{"__typename" => "XWA2EventMyInvitation", "rsvp_status" => rsvp_of(ev, state.jid)}
            }
          end)
      }
    }
  end

  ## ── Invitations / RSVP ───────────────────────────────────────────────

  defp add_invitations(vars, state) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        %{"event_add_invitations" => %{"invitation_add_outcome" => outcome(0, 0)}}

      ev ->
        jids = extract_jids(input)
        invites = ev["invitees"] || []

        new_entries =
          jids
          |> Enum.map(fn j -> %{"jid" => canonical(j), "rsvp" => "NO_RESPONSE", "created_ts" => System.system_time(:second)} end)
          |> Enum.reject(fn e -> Enum.any?(invites, &(&1["jid"] == e["jid"])) end)

        updated = Map.put(ev, "invitees", invites ++ new_entries)
        :ok = Store.put(:config, event_key(ev["id"]), updated)
        _ = state

        %{
          "event_add_invitations" => %{
            "invitation_add_outcome" => outcome(length(new_entries), 0),
            "privacy_aware_invitation" => invitation_json(updated)
          }
        }
    end
  end

  defp remove_invitations(vars, state) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        %{"xwa_event_remove_invitations" => %{"privacy_aware_invitation" => empty_invitation()}}

      ev ->
        jids = input["invitee_jids"] || input["lids"] || input["jids"] || []

        remaining =
          Enum.reject(ev["invitees"] || [], fn e -> canonical(e["jid"]) in Enum.map(List.wrap(jids), &canonical/1) end)

        updated = Map.put(ev, "invitees", remaining)
        :ok = Store.put(:config, event_key(ev["id"]), updated)
        _ = state
        %{"xwa_event_remove_invitations" => %{"privacy_aware_invitation" => invitation_json(updated)}}
    end
  end

  defp rsvp(vars, state) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)
    status = to_string(input["rsvp_status"] || input["status"] || "GOING")

    case event do
      nil ->
        %{"event_update_rsvp" => %{"privacy_aware_invitation" => empty_invitation()}}

      ev ->
        me = canonical(state.jid || "")
        invitees = ev["invitees"] || []

        invitees =
          case Enum.find_index(invitees, &(canonical(&1["jid"]) == me)) do
            nil -> invitees ++ [%{"jid" => me, "rsvp" => status, "created_ts" => System.system_time(:second)}]
            idx -> List.replace_at(invitees, idx, %{Enum.at(invitees, idx) | "rsvp" => status})
          end

        updated = Map.put(ev, "invitees", invitees)
        :ok = Store.put(:config, event_key(ev["id"]), updated)

        %{
          "event_update_rsvp" => %{
            "privacy_aware_invitation" => invitation_json(updated),
            "privacy_aware_my_invitation" => %{"__typename" => "XWA2EventMyInvitation", "rsvp_status" => status}
          }
        }
    end
  end

  defp join_link(vars, state) do
    input = parse_map(vars["input"]) || %{}
    token = input["link_token"] || input["token"] || ""
    ev = Enum.find(all_events(), &(&1["invite_link"] == token and token != ""))

    case ev do
      nil ->
        %{"xwa_event_join_via_link" => %{}}

      event ->
        me = canonical(state.jid || "")
        invitees = event["invitees"] || []

        invitees =
          if Enum.any?(invitees, &(canonical(&1["jid"]) == me)) do
            invitees
          else
            invitees ++ [%{"jid" => me, "rsvp" => "GOING", "created_ts" => System.system_time(:second)}]
          end

        updated = Map.put(event, "invitees", invitees)
        :ok = Store.put(:config, event_key(event["id"]), updated)

        %{
          "xwa_event_join_via_link" => %{
            "privacy_aware_event" => event_json(updated),
            "privacy_aware_invitation" => invitation_json(updated),
            "privacy_aware_my_invitation" => %{"__typename" => "XWA2EventMyInvitation", "rsvp_status" => "GOING"}
          }
        }
    end
  end

  defp leave(vars, state) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        %{"xwa_event_remove_self_invitation" => %{"success" => "false"}}

      ev ->
        me = canonical(state.jid || "")
        remaining = Enum.reject(ev["invitees"] || [], &(canonical(&1["jid"]) == me))
        updated = Map.put(ev, "invitees", remaining)
        :ok = Store.put(:config, event_key(ev["id"]), updated)
        %{"xwa_event_remove_self_invitation" => %{"success" => "true"}}
    end
  end

  ## ── Invite links / preview ───────────────────────────────────────────

  defp link_get(vars, action) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        key = if action == :rotate, do: "xwa_event_rotate_invite_link", else: "xwa_event_get_or_create_invite_link"
        %{key => %{"link_token" => ""}}

      ev ->
        token =
          if action == :rotate or not is_binary(ev["invite_link"]) or ev["invite_link"] == "" do
            new_token = "evtlink-" <> Base.encode16(:crypto.strong_rand_bytes(12), case: :lower)
            updated = Map.put(ev, "invite_link", new_token)
            :ok = Store.put(:config, event_key(ev["id"]), updated)
            new_token
          else
            ev["invite_link"]
          end

        key = if action == :rotate, do: "xwa_event_rotate_invite_link", else: "xwa_event_get_or_create_invite_link"
        %{key => %{"link_token" => token}}
    end
  end

  defp link_invalidate(vars) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    case event do
      nil ->
        %{"xwa_event_invalidate_invite_link" => %{"success" => "false"}}

      ev ->
        updated = Map.put(ev, "invite_link", nil)
        :ok = Store.put(:config, event_key(ev["id"]), updated)
        %{"xwa_event_invalidate_invite_link" => %{"success" => "true"}}
    end
  end

  defp link_preview(vars) do
    input = parse_map(vars["input"]) || %{}
    token = input["link_token"] || input["token"] || ""
    event = Enum.find(all_events(), &(&1["invite_link"] == token and token != ""))

    case event do
      nil ->
        %{"xwa_event_get_link_preview" => %{}}

      ev ->
        %{
          "xwa_event_get_link_preview" => %{
            "creator_pushname" => ev["creator_pushname"] || "",
            "privacy_aware_event" => event_json(ev),
            "privacy_aware_invitation" => invitation_json(ev),
            "privacy_aware_my_invitation" => %{"__typename" => "XWA2EventMyInvitation"}
          }
        }
    end
  end

  defp guest_joined(vars) do
    input = parse_map(vars["input"]) || %{}
    event = find_event(vars) || find_event(input)

    %{
      "xwa2_notify_event_on_guest_joined_wa" => %{
        "event_id" => (event && event["id"]) || input["event_id"] || "",
        "event_name" => (event && event["name"]) || "",
        "guest_lid" => input["guest_lid"] || "",
        "is_user_visible" => true,
        "pn" => input["pn"] || "",
        "username" => input["username"] || ""
      }
    }
  end

  ## ── Storage / JSON helpers ───────────────────────────────────────────

  defp event_key(id), do: "event:" <> to_string(id)

  defp all_events do
    Store.all(:config)
    |> Enum.filter(fn {k, _v} -> is_binary(k) and String.starts_with?(k, "event:") end)
    |> Enum.map(fn {_k, v} -> v end)
    |> Enum.filter(&is_map/1)
  end

  defp find_event(vars) do
    input = parse_map(vars["input"]) || %{}
    id = vars["event_id"] || vars["id"] || input["event_id"] || input["id"] || ""

    cond do
      is_binary(id) and id != "" ->
        Store.get(:config, event_key(id))

      true ->
        token = vars["link_token"] || input["link_token"] || ""
        if token != "", do: Enum.find(all_events(), &(&1["invite_link"] == token)), else: nil
    end
  end

  defp base_event(input, id, now, state) do
    loc = parse_map(input["location"]) || %{}
    creator = canonical(state.jid || input["creator_lid"] || "")

    %{
      "id" => id,
      "name" => to_string(input["name"] || ""),
      "description" => to_string(input["description"] || ""),
      "start_ts" => parse_int(input["start_ts_sec"] || input["start_ts"] || input["start_time"] || now + 3600),
      "end_ts" => parse_int(input["end_ts_sec"] || input["end_ts"] || input["end_time"] || now + 7200),
      "reminder_ts" => parse_int(input["reminder_ts_sec"] || 0),
      "max_additional_guests" => to_string(input["max_additional_guests"] || "0"),
      "status" => to_string(input["status"] || "ACTIVE"),
      "creator" => creator,
      "creator_pushname" => to_string(input["creator_pushname"] || ""),
      "cover_uri" => to_string(input["cover_image_uri"] || get_in(input, ["cover_image", "uri"]) || ""),
      "cover_handle" => to_string(input["cover_image_handle"] || ""),
      "is_preset_image" => input["is_preset_image"] == true,
      "call_link" => parse_map(input["call_link"]) || %{"is_waiting_room_enabled" => false, "media_type" => "", "token" => ""},
      "location" => %{
        "name" => to_string(loc["name"] || ""),
        "address" => to_string(loc["address"] || ""),
        "web_url" => to_string(loc["web_url"] || ""),
        "latitude" => to_string(get_in(loc, ["coordinates", "latitude"]) || loc["latitude"] || ""),
        "longitude" => to_string(get_in(loc, ["coordinates", "longitude"]) || loc["longitude"] || "")
      },
      "invite_link" => nil,
      "invitees" => [],
      "created_ts" => now,
      "updated_ts" => now
    }
  end

  defp apply_fields(ev, input) do
    Enum.reduce(input, ev, fn {k, v}, acc ->
      case k do
        "name" -> Map.put(acc, "name", to_string(v))
        "description" -> Map.put(acc, "description", to_string(v))
        "start_ts_sec" -> Map.put(acc, "start_ts", parse_int(v))
        "start_ts" -> Map.put(acc, "start_ts", parse_int(v))
        "end_ts_sec" -> Map.put(acc, "end_ts", parse_int(v))
        "end_ts" -> Map.put(acc, "end_ts", parse_int(v))
        "reminder_ts_sec" -> Map.put(acc, "reminder_ts", parse_int(v))
        "max_additional_guests" -> Map.put(acc, "max_additional_guests", to_string(v))
        "status" -> Map.put(acc, "status", to_string(v))
        "location" ->
          loc = parse_map(v) || %{}
          Map.put(acc, "location", %{
            "name" => to_string(loc["name"] || ""),
            "address" => to_string(loc["address"] || ""),
            "web_url" => to_string(loc["web_url"] || ""),
            "latitude" => to_string(get_in(loc, ["coordinates", "latitude"]) || loc["latitude"] || ""),
            "longitude" => to_string(get_in(loc, ["coordinates", "longitude"]) || loc["longitude"] || "")
          })
        _ -> acc
      end
    end)
  end

  defp event_json(ev) do
    %{
      "id" => ev["id"] || "",
      "name" => ev["name"] || "",
      "description" => ev["description"] || "",
      "start_ts_sec" => to_string(ev["start_ts"] || 0),
      "end_ts_sec" => to_string(ev["end_ts"] || 0),
      "reminder_ts_sec" => to_string(ev["reminder_ts"] || 0),
      "max_additional_guests" => to_string(ev["max_additional_guests"] || "0"),
      "status" => ev["status"] || "ACTIVE",
      "creator_lid" => ev["creator"] || "",
      "created_ts_sec" => to_string(ev["created_ts"] || 0),
      "last_updated_ts_usec" => Integer.to_string((ev["updated_ts"] || 0) * 1_000_000),
      "cover_image_handle" => ev["cover_handle"] || "",
      "cover_image" => %{
        "is_preset_image" => ev["is_preset_image"] == true,
        "uri" => ev["cover_uri"] || ""
      },
      "call_link" => %{
        "is_waiting_room_enabled" => get_in(ev, ["call_link", "is_waiting_room_enabled"]) == true,
        "media_type" => to_string(get_in(ev, ["call_link", "media_type"]) || ""),
        "token" => to_string(get_in(ev, ["call_link", "token"]) || "")
      },
      "location" => %{
        "name" => get_in(ev, ["location", "name"]) || "",
        "address" => get_in(ev, ["location", "address"]) || "",
        "web_url" => get_in(ev, ["location", "web_url"]) || "",
        "coordinates" => %{
          "latitude" => get_in(ev, ["location", "latitude"]) || "",
          "longitude" => get_in(ev, ["location", "longitude"]) || ""
        }
      }
    }
  end

  defp invitation_json(ev) do
    invitees = ev["invitees"] || []

    counts =
      Enum.reduce(invitees, %{"going" => 0, "maybe" => 0, "no_response" => 0, "not_going" => 0}, fn i, acc ->
        key =
          case String.upcase(to_string(i["rsvp"] || "NO_RESPONSE")) do
            "GOING" -> "going"
            "MAYBE" -> "maybe"
            "NOT_GOING" -> "not_going"
            _ -> "no_response"
          end

        Map.update(acc, key, 1, &(&1 + 1))
      end)

    %{
      "count_by_rsvp_status" => %{
        "going" => Integer.to_string(counts["going"]),
        "maybe" => Integer.to_string(counts["maybe"]),
        "no_response" => Integer.to_string(counts["no_response"]),
        "not_going" => Integer.to_string(counts["not_going"])
      },
      "invitation_list" =>
        Enum.map(invitees, fn i ->
          %{
            "created_ts_sec" => to_string(i["created_ts"] || 0),
            "extra_guest_count" => 0,
            "guest_name" => "",
            "invitee_lid" => i["jid"] || "",
            "is_wa_user" => true,
            "last_updated_ts_usec" => "0",
            "phone_number" => 0,
            "rsvp_status" => to_string(i["rsvp"] || "NO_RESPONSE"),
            "username" => ""
          }
        end),
      "last_updated_ts_usec" => Integer.to_string((ev["updated_ts"] || 0) * 1_000_000),
      "total_invited_count" => length(invitees)
    }
  end

  defp empty_invitation do
    %{
      "count_by_rsvp_status" => %{"going" => "0", "maybe" => "0", "no_response" => "0", "not_going" => "0"},
      "invitation_list" => [],
      "last_updated_ts_usec" => "0",
      "total_invited_count" => 0
    }
  end

  defp rsvp_of(ev, jid) do
    me = canonical(jid || "")

    case Enum.find(ev["invitees"] || [], &(canonical(&1["jid"]) == me)) do
      nil -> "NO_RESPONSE"
      i -> to_string(i["rsvp"] || "NO_RESPONSE")
    end
  end

  defp outcome(successful, failed) do
    %{
      "failed_count" => failed,
      "invalid_count" => 0,
      "is_retryable" => false,
      "newly_added_lids" => "",
      "successful_count" => successful
    }
  end

  defp extract_jids(input) do
    candidates =
      input["invitee_jids"] || input["jids"] || input["lids"] || input["participants"] || []

    candidates
    |> List.wrap()
    |> Enum.map(fn
      j when is_binary(j) -> j
      m when is_map(m) -> m["jid"] || m["lid"] || m["pn"] || ""
      _ -> ""
    end)
    |> Enum.reject(&(&1 == ""))
  end

  defp canonical(jid) do
    if is_binary(jid) and jid != "", do: WA.Features.Groups.canonical_user(jid), else: ""
  end

  defp parse_map(nil), do: nil
  defp parse_map(v) when is_map(v), do: v
  defp parse_map(v) when is_binary(v) do
    case JSON.decode(v) do
      {:ok, m} when is_map(m) -> m
      _ -> nil
    end
  end
  defp parse_map(_), do: nil

  defp parse_int(v) when is_integer(v), do: v
  defp parse_int(v) when is_binary(v) do
    case Integer.parse(v) do
      {n, _} -> n
      :error -> 0
    end
  end
  defp parse_int(_), do: 0
end
