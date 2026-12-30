defmodule WA.Session.MEX.Group do

  alias WA.Features.Groups
  alias WA.Session.MEX

  @group_info_ids ~w(29069915892672166 28851008657931674 29797839469820279 39992921546989318 29138189105874743 23972005349071865 9935467776504344)
  @group_invite_code "29247029834912157"
  @group_invite_info "29529909513314569"
  @linked_group_info "29608014298802449"
  @membership_requests "29467610452833458"
  @update_property "9418211574894172"
  @group_create "29046093075066249"
  @group_join "29541579818810800"
  @membership_retry "30207350148852463"
  @email_invites "27742383052126908"
  @email_invites_create "28924495523913129"
  @email_invites_remind "40721519510794913"
  @store_invite_sms "26810859745268181"
  @store_and_send_sms "29313771494886407"
  @group_encryption_keys "29291065607169627"
  @meta_config_fetch "29209337582067364"
  @transfer_ownership "29643783178598899"
  @subgroup_count "24079399904996141"
  @is_internal "34119218944390847"

  def mex_dispatch(query_id, vars, state) do
    cond do
      query_id in @group_info_ids ->
        gid = group_id(vars)

        case gid && Groups.get(gid) do
          nil ->
            WA.Session.MEX.Fallback.response(query_id) || %{}

          group ->
            case query_id do
              id when id in ["23972005349071865", "9935467776504344"] ->
                subgroup_payload(query_id, gid, group)

              _ ->
                %{"xwa2_group_query_by_id" => MEX.group_query_payload(group)}
            end
        end

      query_id == @group_invite_code ->
        gid = group_id(vars)

        case gid && Groups.get(gid) do
          nil ->
            %{}

          group ->
            %{
              "xwa2_group_query_by_id" => %{
                "__typename" => "XWA2GroupRegularGroup",
                "id" => gid,
                "invite_code" => group["invite_code"] || ""
              }
            }
        end

      query_id == @group_invite_info ->
        code = vars["invite_code"] || get_in(vars, ["input", "invite_code"]) || ""

        case Groups.find_by_invite(code) do
          nil ->
            WA.Session.MEX.Fallback.response("29529909513314569") || %{}

          group ->
            %{"xwa2_group_query_by_id" => MEX.group_query_payload(group)}
        end

      query_id == @linked_group_info ->
        gid = vars["sub_group_jid_hint"] || vars["group_jid"] || group_id(vars)

        case gid && Groups.get(normalize_gid(gid)) do
          nil ->
            %{}

          group ->
            %{"xwa2_group_query_by_id" => MEX.group_query_payload(group)}
        end

      query_id == @membership_requests ->
        gid = group_id(vars)

        case gid && Groups.get(gid) do
          nil ->
            WA.Session.MEX.Fallback.response(query_id) || %{}

          group ->
            edges =
              (group["join_requests"] || [])
              |> Enum.map(fn r ->
                %{
                  "node" => %{
                    "jid" => r["jid"] || "",
                    "request_time" => Integer.to_string(r["t"] || 0)
                  }
                }
              end)

            %{
              "xwa2_group_query_by_id" => %{
                "__typename" => "XWA2GroupRegularGroup",
                "id" => gid,
                "membership_approval_requests" => %{"edges" => edges}
              }
            }
        end

      query_id == @update_property ->
        group_update_property(vars, state)

      query_id == @group_create ->
        group_create(vars, state)

      query_id == @group_join ->
        group_join(vars, state)

      query_id == @membership_retry ->
        %{"xwa2_group_membership_request_update" => []}

      query_id in [@email_invites, @email_invites_create, @email_invites_remind, @store_invite_sms, @store_and_send_sms] ->
        email_invites(query_id, vars)

      query_id == @group_encryption_keys ->
        gid = group_id(vars) || ""

        %{
          "xwa2_notify_group_on_prop_change" => %{
            "id" => gid,
            "group_encryption_key" => %{
              "key_id" => "",
              "key_update_time" => System.system_time(:second),
              "public_key_payload" => ""
            }
          }
        }

      query_id == @meta_config_fetch ->
        %{"xwa_wa_meta_config_fetch" => %{"fetch_result_json" => false, "mc_ep_version" => 0}}

      query_id == @transfer_ownership ->
        %{
          "xwa2_group_update_users_role" => %{
            "group_id" => group_id(vars) || "",
            "lid_migration_state" => %{"addressing_mode" => "PN"}
          }
        }

      query_id == @subgroup_count ->
        gid = group_id(vars)

        edges =
          case gid && Groups.get(gid) do
            nil -> []
            group ->
              group
              |> linked_children()
              |> Enum.map(fn c ->
                %{"node" => %{"id" => c["jid"], "total_participants_count" => length(c["participants"] || [])}}
              end)
          end

        %{
          "xwa2_group_query_by_id" => %{
            "__typename" => "XWA2GroupRegularGroup",
            "id" => gid || "",
            "sub_groups" => %{"edges" => edges}
          }
        }

      query_id == @is_internal ->
        gid = group_id(vars) || ""
        %{"xwa2_group_query_by_id" => %{"__typename" => "XWA2GroupRegularGroup", "id" => gid, "properties" => %{"internal" => "OFF"}}}

      true ->
        nil
    end
  end

  defp subgroup_payload(query_id, gid, group) do
    children = linked_children(group)

    case query_id do
      "23972005349071865" ->
        edges =
          (group["sub_group_suggestions"] || [])
          |> Enum.map(fn s ->
            %{"node" => %{"id" => s["jid"] || "", "subject" => %{"value" => s["subject"] || "", "creation_time" => 0}}}
          end)

        %{"xwa2_group_query_by_id" => %{"__typename" => "XWA2GroupRegularGroup", "id" => gid, "sub_group_suggestions" => %{"edges" => edges}}}

      _ ->
        edges =
          Enum.map(children, fn c ->
            %{"node" => %{"id" => c["jid"], "subject" => %{"value" => c["subject"] || "", "creation_time" => c["creation"] || 0}, "total_participants_count" => length(c["participants"] || [])}}
          end)

        default =
          case children do
            [first | _] -> %{"id" => first["jid"], "subject" => %{"creation_time" => first["creation"] || 0, "value" => first["subject"] || ""}}
            [] -> %{"id" => "", "subject" => %{"creation_time" => 0, "value" => ""}}
          end

        %{
          "xwa2_group_query_by_id" => %{
            "__typename" => "XWA2GroupRegularGroup",
            "id" => gid,
            "default_sub_group" => default,
            "sub_groups" => %{"edges" => edges}
          }
        }
    end
  end

  defp linked_children(group) do
    Groups.linked_children(group)
  rescue
    _ -> []
  end

  defp group_update_property(vars, _state) do
    gid = group_id(vars)
    update = parse_map(vars["update"]) || parse_map(vars["input"]) || %{}

    case gid && Groups.get(gid) do
      nil ->
        %{"xwa2_group_update_property" => %{"id" => gid || "", "state" => "FAIL"}}

      group ->
        updated =
          Enum.reduce(update, group, fn {k, v}, acc ->
            case k do
              "subject" -> Map.put(acc, "subject", to_string(v))
              "description" -> Map.put(acc, "description", to_string(v))
              "locked" -> Map.put(acc, "locked", v in [true, "true", "ON", "on"])
              "announcement" -> Map.put(acc, "announce", v in [true, "true", "ON", "on"])
              "announce" -> Map.put(acc, "announce", v in [true, "true", "ON", "on"])
              "ephemeral" -> Map.put(acc, "ephemeral", parse_int_or(v, 0))
              "membership_approval_mode_enabled" -> Map.put(acc, "join_approval", v in [true, "true", "ON", "on"])
              _ -> acc
            end
          end)

        case Groups.update(gid, fn _ -> updated end) do
          {:ok, _} -> %{"xwa2_group_update_property" => %{"id" => gid, "state" => "SUCCESS"}}
          _ -> %{"xwa2_group_update_property" => %{"id" => gid, "state" => "FAIL"}}
        end
    end
  end

  defp group_create(vars, state) do
    input = parse_map(vars["input"]) || %{}
    subject = to_string(input["subject"] || input["subject_text"] || "")

    participants =
      (input["participants"] || [])
      |> Enum.map(fn p ->
        cond do
          is_binary(p) -> p
          is_map(p) -> p["jid"] || p["pn"] || p["phone_number"] || p["id"] || ""
          true -> ""
        end
      end)
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(&normalize_user_jid/1)
      |> Enum.uniq()

    case Groups.create(state.jid, subject, participants, %{}) do
      {:ok, group} ->
        %{
          "xwa2_group_create" => %{
            "group" => %{
              "__typename" => "XWA2GroupRegularGroup",
              "id" => group["jid"],
              "jid" => group["jid"],
              "creation_time" => group["creation"] || 0,
              "creator" => %{"id" => state.jid || "", "jid" => state.jid || ""},
              "subject" => %{"value" => group["subject"] || subject, "creation_time" => group["creation"] || 0}
            },
            "participant_responses" => []
          }
        }

      _ ->
        %{"xwa2_group_create" => %{}}
    end
  end

  defp group_join(vars, state) do
    input = parse_map(vars["input"]) || %{}
    code = input["invite_code"] || vars["invite_code"] || ""
    gid = input["group_jid"] || input["jid"] || group_id(vars)

    group =
      cond do
        gid != nil -> Groups.get(normalize_gid(gid))
        code != "" -> Groups.find_by_invite(code)
        true -> nil
      end

    case group do
      nil ->
        %{"xwa2_group_join" => %{"__typename" => "XWA2GroupJoinResponse", "error_code" => "INVALID_INVITE", "response_code" => "ERROR"}}

      g ->
        user = Groups.canonical_user(state.jid || "")
        phone = user |> String.split("@", parts: 2) |> hd()
        account = WA.Core.Accounts.get_account(phone)
        lid = if account, do: WA.Core.Accounts.lid_jid(account.lid_user, 0), else: nil

        participant = %{"jid" => user, "lid" => lid, "role" => nil}

        case Groups.update(g["jid"], fn gr ->
               ps = gr["participants"] || []
               if Enum.any?(ps, &(&1["jid"] == user)), do: gr, else: Map.put(gr, "participants", ps ++ [participant])
             end) do
          {:ok, _} -> %{"xwa2_group_join" => %{"__typename" => "XWA2GroupJoinResponse", "error_code" => "", "response_code" => "SUCCESS"}}
          _ -> %{"xwa2_group_join" => %{"__typename" => "XWA2GroupJoinResponse", "error_code" => "ERROR", "response_code" => "ERROR"}}
        end
    end
  end

  defp email_invites(query_id, vars) do
    input = parse_map(vars["input"]) || %{}
    gid = input["group_jid"] || group_id(vars) || ""

    case query_id do
      "27742383052126908" ->
        %{"xwa2_group_query_email_invites" => %{"group_jid" => gid, "invites" => []}}

      "28924495523913129" ->
        %{"xwa2_group_create_email_invites" => %{"group_jid" => gid, "participant_responses" => []}}

      "40721519510794913" ->
        %{"xwa2_group_remind_email_invite" => %{"code" => "", "invite" => %{"email" => "", "expiration_time_in_sec" => "0", "invite_id" => "", "reminders_count" => 0}}}

      "29313771494886407" ->
        %{"xwa2_group_store_and_send_invite_sms" => %{"group_jid" => gid, "participant_responses" => []}}

      _ ->
        %{"xwa2_group_store_invites_sms" => %{"group_jid" => gid, "participant_responses" => []}}
    end
  end

  defp group_id(vars) do
    id =
      vars["id"] || vars["group_id"] || vars["group_jid"] ||
        get_in(vars, ["input", "group_jid"]) || get_in(vars, ["input", "group_id"]) ||
        get_in(vars, ["input", "id"])

    if is_binary(id) and id != "", do: normalize_gid(id), else: nil
  end

  defp normalize_gid(id) do
    if String.contains?(id, "@"), do: id, else: id <> "@g.us"
  end

  defp normalize_user_jid(jid) do
    cond do
      String.contains?(jid, "@") -> jid
      WA.Core.Ids.digits?(jid) -> jid <> "@s.whatsapp.net"
      true -> jid
    end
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

  defp parse_int_or(v, _default) when is_integer(v), do: v
  defp parse_int_or(v, default) when is_binary(v) do
    case Integer.parse(v) do
      {n, _} -> n
      :error -> default
    end
  end
  defp parse_int_or(_, default), do: default
end
