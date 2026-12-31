defmodule WA.Session.MEX do
  @moduledoc """
  MEX (`w:mex`) query dispatch: newsletter operations, text status, group
  query payloads, integrity/identity queries and the typed fallback for
  unknown query ids.
  """

  import WA.Session.Helpers
  require Logger
  alias WA.Codec

  def handle_mex_iq(state, node, child) do
    query =
      if child["tag"] == "query" do
        child
      else
        Enum.find(Codec.children(node), &(&1["tag"] == "query"))
      end

    if query do
      query_id = attr(query, "query_id") || ""
      Logger.info("MEX query_id=#{query_id}")

      variables =
        case text_content(query) do
          text when is_binary(text) ->
            case JSON.decode(text) do
              {:ok, %{"variables" => v}} when is_map(v) -> v
              {:ok, %{} = other} -> other
              _ -> %{}
            end

          _ ->
            %{}
        end

      data = mex_dispatch(query_id, variables, state)
      json = JSON.encode!(%{"data" => data})
      {:ok, push_iq_result(state, node, [Codec.bin_node("result", %{}, json)])}
    else
      {:ok, push_iq_result(state, node, [])}
    end
  end

  @mex_newsletter_subscribed ~w(6388546374527196 8621797084555037 25399611239711790)
  @mex_newsletter_follow ~w(9926858900719341 8621797084555037 24404358912487870)
  @mex_newsletter_unfollow ~w(6392786840836363 8782612271820087 9767147403369991)
  @mex_newsletter_create ~w(6234210096708695 27527996220149684 25149874324715067 8823471724422422)
  @mex_newsletter_mute ~w(6274038279359549 5971669009605755 6068417879924485 6104029483058502 31938993655691868 29766401636284406 9864994326891137)
  @mex_newsletter_fetch ~w(6563316087068696 9779843322044422 27456920720571478 26944199458535748)
  @mex_newsletter_update ~w(7150902998257522 7839742399440946 24250201037901610)
  @mex_newsletter_recommended ~w(7263823273662354 27256776790637714 25806748772361516)
  @mex_newsletter_directory ~w(6190824427689257 26125047313831973 26301059626252132)
  @mex_newsletter_similar ~w(26217043484590756)
  @mex_newsletter_categories ~w(35266481849605779)
  @mex_newsletter_followers ~w(27472091235714801)
  @mex_newsletter_subscribers ~w(9800646650009898 25403502652570342 9783111038412085)
  @mex_newsletter_admin_info ~w(26278439461859188 9801384413216421 7130823597031706)

  @mex_set_status "9152604461510864"
  @mex_text_status_list "24072923595647473"
  @mex_delete_newsletter "30062808666639665"
  @mex_change_owner ~w(7341777602580933 9546742745432473)
  @mex_demote ~w(6551828931592903 9880997548630971)
  @mex_admin_invite_create "9387141988078609"
  @mex_admin_invite_accept "9580828702035549"
  @mex_admin_invite_revoke "9656078347839416"
  @mex_pending_invites "28049623068067370"
  @mex_admin_profiles "29890172817338492"
  @mex_insights "9853618868050977"
  @mex_pin "27165709459706559"
  @mex_unpin "28007176042216937"
  @mex_poll_voters "9407762219322536"
  @mex_reaction_senders "29575462448733991"
  @mex_qresp_state "24636260219323456"
  @mex_admin_profile_setting "28226671310350649"
  @mex_enforcements "27835373536068060"
  @mex_reports "35936238352686172"
  @mex_admin_caps "29854140540934001"
  @mex_star_inc "29297669133230872"
  @mex_star_dec "29205792952420958"
  @mex_paid_label "26102375079404865"
  @mex_ai_label "27909718265289596"
  @mex_domain_preview "9849510985088294"
  @mex_exposures "25260800823586918"
  @mex_message_capping_old "24503548349331633"
  @mex_message_capping "27910975521856601"

  @ios_mex_ids ~w(
    25377013171916372
    34584235367888222
    24515152461499880
    29138189105874743
    25285659027707410
  )

  defp mex_dispatch(query_id, vars, state) do
    cond do
      query_id in @ios_mex_ids ->
        ios_mex_response(query_id, vars, state)

      # FetchTextStatusList: vars.input = [%{"jid" => ...}] -> one entry per jid
      # (WA Web errors with "No response for jid in batch" for missing jids).
      WA.Session.MEX.ContactDiscovery.handles?(query_id) ->
        WA.Session.MEX.ContactDiscovery.response(vars)

      query_id == @mex_text_status_list ->
        entries =
          case vars["input"] do
            list when is_list(list) -> list
            %{} = m -> List.wrap(m["input"] || [])
            _ -> []
          end

        items =
          Enum.flat_map(entries, fn item ->
            jid = if is_map(item), do: item["jid"] || item["id"], else: item

            if is_binary(jid) and jid != "" do
              phone = phone_part(jid)
              text = WA.Session.Privacy.status_text(phone)
              ts = WA.Session.Privacy.status_ts(phone)

              [
                %{
                  "jid" => jid,
                  "text" => text || "",
                  "last_update_time" => ts,
                  "ephemeral_duration_sec" => 0
                }
              ]
            else
              []
            end
          end)

        %{"xwa2_text_status_list" => items}

      query_id == @mex_set_status ->
        input = vars["input"] || %{}

        text =
          cond do
            is_binary(input["text"]) ->
              input["text"]

            is_map(input["emoji"]) and is_binary(input["emoji"]["content"]) ->
              input["emoji"]["content"]

            true ->
              nil
          end

        if is_binary(text) do
          phone = state.phone || phone_part(state.jid || "")
          WA.Session.Privacy.set_status(phone, text)
        end

        %{"xwa2_update_text_status" => %{"result" => "SUCCESS"}}

      query_id == @mex_delete_newsletter ->
        jid = vars["newsletter_id"] || ""
        WA.Features.Newsletters.delete(jid)

        %{
          "xwa2_newsletter_delete_v2" => %{
            "id" => jid,
            "state" => %{"type" => "DELETED"}
          }
        }

      query_id in @mex_newsletter_follow and is_binary(vars["newsletter_id"]) ->
        mex_follow(state, vars["newsletter_id"], query_id)

      query_id in @mex_newsletter_subscribed and not is_binary(vars["newsletter_id"]) ->
        %{
          "xwa2_newsletter_subscribed" =>
            Enum.map(
              WA.Features.Newsletters.list_for(state.jid),
              &WA.Features.Newsletters.metadata(&1, state.jid)
            )
        }

      query_id in @mex_newsletter_unfollow ->
        mex_unfollow(state, vars["newsletter_id"], query_id)

      query_id in @mex_newsletter_create ->
        input = vars["newsletter_input"] || vars["input"] || %{}

        newsletter =
          WA.Features.Newsletters.create(
            state.jid,
            input["name"] || "",
            input["description"] || ""
          )

        %{"xwa2_newsletter_create" => WA.Features.Newsletters.metadata(newsletter, state.jid)}

      query_id in @mex_newsletter_update ->
        jid = vars["newsletter_id"] || get_in(vars, ["input", "newsletter_id"]) || ""
        updates = vars["updates"] || get_in(vars, ["input", "updates"]) || %{}

        case WA.Features.Newsletters.get(jid) do
          nil ->
            %{}

          n ->
            updated =
              %{
                "name" => updates["name"] || n["name"],
                "description" => updates["description"] || n["description"]
              }

            n =
              WA.Features.Newsletters.update_metadata(jid, updated)

            n =
              case Map.fetch(updates, "picture") do
                {:ok, pic} when is_binary(pic) ->
                  WA.Features.Newsletters.set_picture(jid, pic) || n

                _ ->
                  n
              end

            %{"xwa2_newsletter_update" => WA.Features.Newsletters.metadata(n, state.jid)}
        end

      query_id in @mex_newsletter_mute and is_binary(vars["newsletter_id"]) ->
        mute? =
          cond do
            query_id in ~w(6274038279359549 5971669009605755 29766401636284406) ->
              true

            query_id in ~w(6068417879924485 6104029483058502 9864994326891137) ->
              false

            true ->
              input = parse_mex_input(vars["input"])
              input["mute"] == true or input["muted"] == true or input["action"] == "mute"
          end

        case WA.Features.Newsletters.set_muted(vars["newsletter_id"], state.jid, mute?) do
          nil ->
            %{}

          n ->
            cond do
              query_id == "29766401636284406" ->
                %{
                  "xwa2_newsletter_mute_v2" => %{
                    "id" => n["jid"],
                    "state" => %{"type" => "active"}
                  }
                }

              query_id == "9864994326891137" ->
                %{
                  "xwa2_newsletter_unmute_v2" => %{
                    "id" => n["jid"],
                    "state" => %{"type" => "active"}
                  }
                }

              true ->
                %{"xwa2_newsletter_update" => WA.Features.Newsletters.metadata(n, state.jid)}
            end
        end

      query_id in @mex_newsletter_mute ->
        input = parse_mex_input(vars["input"])
        jid = input["newsletter_id"] || ""
        mute? = input["mute"] == true or input["muted"] == true or input["action"] == "mute"

        case WA.Features.Newsletters.get(jid) do
          nil ->
            %{
              "xwa2_newsletter_update_user_setting" => %{
                "id" => jid,
                "state" => %{"type" => "active"}
              }
            }

          _n ->
            n = WA.Features.Newsletters.set_muted(jid, state.jid, mute?)

            %{
              "xwa2_newsletter_update_user_setting" => %{
                "id" => n["jid"],
                "state" => %{"type" => "active"}
              }
            }
        end

      query_id in @mex_newsletter_fetch ->
        input = parse_mex_input(vars["input"])
        found = mex_find_newsletter(input)

        %{
          "xwa2_newsletter" =>
            if(found, do: WA.Features.Newsletters.metadata(found, state.jid), else: nil)
        }

      query_id in @mex_newsletter_recommended ->
        list =
          WA.Features.Newsletters.list_all()
          |> Enum.map(&WA.Features.Newsletters.metadata(&1, state.jid))

        %{
          "xwa2_newsletters_recommended" => %{
            "page_info" => %{
              "hasNextPage" => "false",
              "hasPreviousPage" => "false",
              "startCursor" => "",
              "endCursor" => ""
            },
            "result" => list
          }
        }

      query_id in @mex_newsletter_directory ->
        input = parse_mex_input(vars["input"])
        search = input["search_text"]

        list =
          WA.Features.Newsletters.list_all()
          |> Enum.filter(fn n ->
            not is_binary(search) or search == "" or
              String.contains?(String.downcase(n["name"] || ""), String.downcase(search))
          end)
          |> Enum.map(&WA.Features.Newsletters.metadata(&1, state.jid))

        key =
          if query_id == "26301059626252132",
            do: "xwa2_newsletters_directory_search",
            else: "xwa2_newsletters_directory_list"

        %{
          key => %{
            "page_info" => %{
              "hasNextPage" => "false",
              "hasPreviousPage" => "false",
              "startCursor" => "",
              "endCursor" => ""
            },
            "result" => list
          }
        }

      query_id in @mex_newsletter_categories ->
        %{"xwa2_newsletters_directory_category_preview" => %{"result" => []}}

      query_id in @mex_newsletter_similar ->
        %{"xwa2_newsletters_similar" => %{"result" => []}}

      query_id in @mex_newsletter_followers ->
        input = parse_mex_input(vars["input"])
        jid = input["newsletter_id"] || ""
        edges = newsletter_follower_edges(jid)

        %{"xwa2_newsletter_followers" => %{"followers" => %{"edges" => edges}}}

      query_id in @mex_newsletter_subscribers ->
        jid = vars["newsletter_id"] || get_in(vars, ["input", "newsletter_id"]) || ""

        if query_id == "9783111038412085" do
          count =
            case WA.Features.Newsletters.get(jid) do
              nil -> 0
              n -> length(n["subscribers"] || [])
            end

          %{"xwa2_newsletter_subscribers" => %{"subscribers" => count}}
        else
          input = parse_mex_input(vars["input"])
          jid = input["newsletter_id"] || jid
          edges = newsletter_follower_edges(jid)
          %{"xwa2_newsletter_subscribers" => %{"subscribers" => %{"edges" => edges}}}
        end

      query_id in @mex_newsletter_admin_info ->
        jid = vars["newsletter_id"] || ""

        case WA.Features.Newsletters.get(jid) do
          nil ->
            %{"xwa2_newsletter_admin" => %{"id" => jid}}

          n ->
            if query_id == "9801384413216421" do
              %{"xwa2_newsletter_admin" => %{"id" => jid, "capabilities" => ""}}
            else
              if query_id == "7130823597031706" do
                %{"xwa2_newsletter_admin" => %{"id" => jid, "admin_count" => 1}}
              else
                %{
                  "xwa2_newsletter_admin" => %{
                    "id" => jid,
                    "admin_count" => 1,
                    "admin_profile" => %{
                      "id" => n["owner"] || "",
                      "name" => n["name"] || "",
                      "picture" => %{"id" => "", "direct_path" => ""}
                    },
                    "admin_settings" => %{"admin_profiles_enabled" => true}
                  }
                }
              end
            end
        end

      query_id in @mex_change_owner ->
        jid = vars["newsletter_id"] || ""
        user = vars["user_id"] || vars["user"] || ""

        n =
          if jid != "" and user != "" do
            WA.Features.Newsletters.set_owner(jid, user)
          else
            WA.Features.Newsletters.get(jid)
          end

        _ = n

        %{
          "xwa2_newsletter_change_owner" => %{
            "__typename" => "XWA2NewsletterAdmin",
            "id" => jid
          }
        }

      query_id in @mex_demote ->
        jid = vars["newsletter_id"] || ""
        user = vars["user_id"] || vars["user"] || ""
        if jid != "" and user != "", do: WA.Features.Newsletters.demote_admin(jid, user)

        %{
          "xwa2_newsletter_admin_demote" => %{
            "__typename" => "XWA2NewsletterAdmin",
            "id" => jid
          }
        }

      query_id == @mex_admin_invite_create ->
        jid = vars["newsletter_id"] || ""
        user = vars["user_id"] || ""
        if jid != "" and user != "", do: WA.Features.Newsletters.add_admin_invite(jid, user)

        %{
          "xwa2_newsletter_admin_invite_create" => %{
            "id" => jid,
            "invite_expiration_time" => System.system_time(:second) + 3 * 24 * 3600
          }
        }

      query_id == @mex_admin_invite_accept ->
        jid = vars["newsletter_id"] || ""
        n = WA.Features.Newsletters.accept_admin_invite(jid, state.jid)

        %{
          "xwa2_newsletter_admin_invite_accept" => %{
            "__typename" => "XWA2NewsletterAdmin",
            "id" => (n && n["jid"]) || jid
          }
        }

      query_id == @mex_admin_invite_revoke ->
        jid = vars["newsletter_id"] || ""
        user = vars["user_id"] || ""
        if jid != "" and user != "", do: WA.Features.Newsletters.revoke_admin_invite(jid, user)

        %{
          "xwa2_newsletter_admin_invite_revoke" => %{
            "__typename" => "XWA2NewsletterAdmin",
            "id" => jid
          }
        }

      query_id == @mex_pending_invites ->
        jid = vars["newsletter_id"] || ""

        invites =
          case WA.Features.Newsletters.get(jid) do
            nil -> []
            n -> Enum.map(n["admin_invites"] || [], fn u -> %{"user" => %{"id" => u}} end)
          end

        %{"xwa2_newsletter_admin" => %{"id" => jid, "pending_admin_invites" => invites}}

      query_id == @mex_admin_profiles ->
        jid = vars["newsletter_id"] || ""

        profiles =
          case WA.Features.Newsletters.get(jid) do
            nil ->
              []

            n ->
              owner = n["owner"] || ""

              [
                %{
                  "id" => owner,
                  "name" => n["name"] || "",
                  "picture" => %{"id" => "", "direct_path" => ""}
                }
              ]
          end

        %{"xwa2_newsletter_admin_profiles" => %{"admin_profiles" => profiles}}

      query_id == @mex_insights ->
        input = parse_mex_input(vars["input"])
        jid = input["newsletter_id"] || vars["newsletter_id"] || ""

        %{
          "xwa2_newsletter_admin_insights" => %{
            "last_update_time" => System.system_time(:second),
            "metrics_status" => "READY",
            "newsletter_id" => jid,
            "result" => [],
            "state" => %{"type" => "active"}
          }
        }

      query_id in [@mex_pin, @mex_unpin] ->
        jid = vars["newsletter_id"] || get_in(vars, ["input", "newsletter_id"]) || ""
        ids = mex_pin_ids(vars)
        mode = if query_id == @mex_pin, do: :pin, else: :unpin
        n = WA.Features.Newsletters.update_pins(jid, ids, mode)
        pinned = (n && n["pinned_messages"]) || []

        key =
          if query_id == @mex_pin,
            do: "xwa2_newsletter_pin_messages",
            else: "xwa2_newsletter_unpin_messages"

        %{key => %{"id" => jid, "thread_metadata" => %{"pinned_messages" => pinned}}}

      query_id == @mex_poll_voters ->
        %{"voter_list" => %{"votes" => []}}

      query_id == @mex_reaction_senders ->
        input = parse_mex_input(vars["input"])
        jid = input["newsletter_id"] || ""
        server_id = input["server_id"] || ""

        reactions =
          case WA.Features.Newsletters.find_message(jid, server_id) do
            nil ->
              []

            m ->
              (m["reactions"] || %{})
              |> Enum.map(fn {code, _count} ->
                %{"reaction_code" => code, "sender_list" => %{"edges" => []}}
              end)
          end

        %{"xwa2_newsletters_reaction_sender_list" => %{"reactions" => reactions}}

      query_id == @mex_qresp_state ->
        %{
          "xwa2_newsletter_question_response_state_update" => %{
            "id" => vars["newsletter_id"] || ""
          }
        }

      query_id == @mex_admin_profile_setting ->
        jid = vars["newsletter_id"] || ""
        n = WA.Features.Newsletters.get(jid)

        %{
          "xwa2_newsletter_update" =>
            if(n, do: WA.Features.Newsletters.metadata(n, state.jid), else: %{"id" => jid})
        }

      query_id == @mex_enforcements ->
        %{
          "xwa2_channel_enforcements" => %{
            "admin_profiles" => [],
            "geosuspensions" => [],
            "profile_picture_deletions" => [],
            "suspensions" => [],
            "violating_messages" => []
          }
        }

      query_id == @mex_reports ->
        %{"xwa2_channels_reports" => %{"channels_reports" => []}}

      query_id == @mex_admin_caps ->
        %{"xwa2_newsletters_admin_capabilities" => []}

      query_id in [@mex_star_inc, @mex_star_dec] ->
        key =
          if query_id == @mex_star_inc,
            do: "xwa2_newsletter_counter_increment",
            else: "xwa2_newsletter_counter_decrement"

        %{key => %{"id" => vars["newsletter_id"] || ""}}

      query_id in [@mex_paid_label, @mex_ai_label] ->
        key =
          if query_id == @mex_paid_label,
            do: "xwa2_newsletter_label_paid_partnership",
            else: "xwa2_newsletter_label_ai_content"

        %{key => %{"id" => vars["newsletter_id"] || ""}}

      query_id == @mex_domain_preview ->
        domains = vars["url_domains"] || []

        previews =
          Enum.map(domains, fn d ->
            domain = if is_binary(d), do: d, else: d["domain"] || d["url_domain"] || ""
            %{"is_previewable" => true, "url_domain" => domain}
          end)

        %{"xwa2_newsletter_message_integrity" => %{"url_previews" => previews}}

      query_id == @mex_exposures ->
        %{"xwa2_newsletter_log_exposures" => %{"__typename" => "XWA2NewsletterLogExposures"}}

      query_id in [@mex_message_capping, @mex_message_capping_old] ->
        WA.Session.MEX.Fallback.response("27910975521856601") || %{}

      true ->
        WA.Session.MEX.Privacy.mex_dispatch(query_id, vars, state) ||
          WA.Session.IQ.Business.mex_dispatch(query_id, vars, state) ||
          WA.Session.MEX.Group.mex_dispatch(query_id, vars, state) ||
          WA.Session.MEX.Event.mex_dispatch(query_id, vars, state) ||
          WA.Session.MEX.Fallback.response(query_id) ||
          %{}
    end
  end

  defp mex_pin_ids(vars) do
    input = parse_mex_input(vars["input"])

    candidates =
      [
        input["server_ids"],
        input["message_ids"],
        input["server_id"],
        input["message_id"],
        vars["server_ids"],
        vars["server_id"]
      ] ++
        case input["messages"] do
          list when is_list(list) ->
            Enum.map(list, fn m ->
              if is_map(m), do: m["server_id"] || m["message_id"], else: m
            end)

          _ ->
            []
        end

    candidates
    |> List.flatten()
    |> Enum.reject(&(&1 in [nil, ""]))
  end

  defp ios_mex_response("25377013171916372", vars, state) do
    jid =
      case get_in(vars, ["input", "query_input"]) do
        [%{"jid" => j}] when is_binary(j) and j != "" -> j
        _ -> state.jid || ""
      end

    state_value = "pass"

    signals = %{
      "__typename" => "XWA2CommonIntegritySignals",
      "is_new_account" => false,
      "is_suspicious_start_chat" => false,
      "join_date_ms" => 0,
      "biz_trust_tier" => "",
      "contacts_integrity_state" => state_value
    }

    %{
      "xwa2_fetch_wa_users" => [
        %{
          "__typename" => "XWA2FetchWAUsersResponse",
          "id" => jid,
          "jid" => jid,
          "contacts_integrity_state" => state_value,
          "common_integrity_signals_info" => signals
        }
      ],
      "contacts_integrity_state" => state_value
    }
  end

  # FetchBotPKICRL: empty (no revocations) CRL.
  defp ios_mex_response("34584235367888222", _vars, _state) do
    %{"xwa2_fetch_feature_pki_crl" => %{"crl" => "", "next_update" => ""}}
  end

  # WWWTriggerAcountRecovery: canonical-auth account recovery trigger; nothing
  # to recover on this server — answer with a success-shaped envelope.
  defp ios_mex_response("24515152461499880", _vars, _state) do
    %{
      "xwa2_trigger_account_recovery" => %{
        "__typename" => "XWA2TriggerAccountRecoveryResponse",
        "status" => "OK"
      }
    }
  end

  defp ios_mex_response("29138189105874743", vars, _state) do
    gid = get_in(vars, ["input", "group_jid"]) || vars["group_id"] || ""

    case WA.Features.Groups.get(gid) do
      nil -> %{}
      group -> %{"xwa2_group_query_by_id" => group_query_payload(group)}
    end
  end

  # GroupUpdatePropertyMutation: echo the updated group id.
  defp ios_mex_response("25285659027707410", vars, _state) do
    %{
      "xwa2_group_update_property" => %{
        "id" => vars["group_id"] || "",
        "state" => "SUCCESS"
      }
    }
  end

  defp ios_mex_response(_query_id, _vars, _state), do: %{}

  def group_query_payload(group) do
    participants = group["participants"] || []

    participant_nodes =
      Enum.map(participants, fn p ->
        %{
          "id" => p["jid"] || "",
          "jid" => p["jid"] || "",
          "pn" => p["jid"] || "",
          "lid" => p["lid"] || "",
          "role" => String.upcase(p["role"] || "member")
        }
      end)

    creator = group["creator"] || ""

    %{
      "__typename" => "XWA2GroupRegularGroup",
      "id" => group["jid"] || "",
      "creation_time" => group["creation"] || 0,
      "creator" => %{"__typename" => "XWA2User", "id" => creator, "pn" => creator},
      "subject" => %{
        "value" => group["subject"] || "",
        "creation_time" => group["creation"] || 0,
        "creator" => %{"__typename" => "XWA2User", "id" => creator, "pn" => creator}
      },
      "description" => %{
        "id" => "",
        "value" => group["description"] || "",
        "creation_time" => 0,
        "creator" => %{"__typename" => "XWA2User", "id" => creator, "pn" => creator}
      },
      "participants" => %{
        "edges" => Enum.map(participant_nodes, fn p -> %{"node" => p} end),
        "participants_phash_match" => ""
      },
      "properties" => %{
        "announcement" => if(group["announce"], do: "ON", else: "OFF"),
        "locked" => if(group["locked"], do: "ON", else: "OFF"),
        "ephemeral" => %{"expiration_time_in_sec" => to_string(group["ephemeral"] || 0)},
        "addressing_mode" => String.upcase(group["addressing_mode"] || "pn"),
        "membership_approval_mode_enabled" => false,
        "allow_non_admin_sub_group_creation" => false
      },
      "state" => "ACTIVE",
      "total_participants_count" => length(participants)
    }
  end

  defp parse_mex_input(nil), do: %{}
  defp parse_mex_input(value) when is_map(value), do: value

  defp parse_mex_input(value) when is_binary(value) do
    case JSON.decode(value) do
      {:ok, %{} = map} -> map
      _ -> %{"newsletter_id" => value}
    end
  end

  defp parse_mex_input(_), do: %{}

  defp newsletter_follower_edges(jid) do
    case WA.Features.Newsletters.get(jid) do
      nil ->
        []

      n ->
        now = System.system_time(:second)

        Enum.map(n["subscribers"] || [], fn user ->
          %{
            "admin_profile" => %{
              "id" => n["owner"] || "",
              "name" => n["name"] || "",
              "picture" => %{"id" => "", "direct_path" => ""}
            },
            "follow_time" => now,
            "node" => %{
              "display_name" => "",
              "id" => user,
              "pn" => user,
              "username_info" => %{"__typename" => "UsernameInfo", "username" => ""}
            },
            "role" => if(user == n["owner"], do: "owner", else: "subscriber")
          }
        end)
    end
  end

  defp mex_follow(state, jid, query_id) do
    newsletter = WA.Features.Newsletters.ensure(state.jid, jid, nil)
    updated = WA.Features.Newsletters.subscribe(newsletter["jid"], state.jid) || newsletter

    if query_id == "24404358912487870" do
      %{"xwa2_newsletter_join_v2" => %{"id" => updated["jid"], "state" => %{"type" => "active"}}}
    else
      %{"xwa2_newsletter_update" => WA.Features.Newsletters.metadata(updated, state.jid)}
    end
  end

  defp mex_unfollow(state, jid, query_id) when is_binary(jid) do
    case WA.Features.Newsletters.unsubscribe(jid, state.jid) do
      nil ->
        %{}

      updated ->
        if query_id == "9767147403369991" do
          %{
            "xwa2_newsletter_leave_v2" => %{
              "id" => updated["jid"],
              "state" => %{"type" => "active"}
            }
          }
        else
          %{"xwa2_newsletter_update" => WA.Features.Newsletters.metadata(updated, state.jid)}
        end
    end
  end

  defp mex_unfollow(_state, _jid, _query_id), do: %{}

  defp mex_find_newsletter(input) do
    key = input["key"] || ""
    type = input["type"] || "JID"

    cond do
      type == "INVITE" or String.starts_with?(key, "https://whatsapp.com/channel/") ->
        code = key |> String.replace("https://whatsapp.com/channel/", "") |> String.trim()
        WA.Features.Newsletters.find_by_invite(code)

      String.contains?(key, "@newsletter") ->
        WA.Features.Newsletters.get(key)

      true ->
        WA.Features.Newsletters.get(key <> "@newsletter")
    end
  end
end
