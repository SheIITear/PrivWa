defmodule WA.Session.IQ.Business do
  import WA.Session.Helpers
  alias WA.Codec
  alias WA.Core.Store
  @server_jid "s.whatsapp.net"

  @catalog_queries %{
    "30445081048424116" => :catalog,
    "9660926520672123" => :product,
    "9430970660362540" => :collections,
    "30125049463760630" => :product_list,
    "9546992575408789" => :single_collection,
    "29516483177936279" => :catalog,
    "28846496438335971" => :product,
    "29398139243143451" => :collections,
    "29053768057577183" => :product_list,
    "40688642257401415" => :single_collection
  }

  @mex_merchant_compliance_get "25960403573553316"
  @mex_merchant_compliance_set "25188352884120072"
  @mex_query_order "40795156080097952"

  ## ── fb:thrift_iq ─────────────────────────────────────────────────────

  def handle_fb_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    tags = Codec.children(node) |> Enum.map(& &1["tag"])

    cond do
      child["tag"] == "order" ->
        order_iq(state, node, child)

      child["tag"] == "parameters" ->
        business_token_exchange(state, node, child, phone)

      Enum.any?(tags, &(&1 in ["account_number", "expected_source_url"])) ->
        {:ok, push_iq_result(state, node, [Codec.node("context", %{}, [])])}

      attr(node, "type") == "set" and Enum.any?(tags, &(&1 in ["media", "media_list"])) ->
        # CtwaNativeAdUploadAdMediaRequest: echo the media descriptors back.
        echoed = Enum.filter(Codec.children(node), &(&1["tag"] in ["media", "media_list"]))
        {:ok, push_iq_result(state, node, echoed)}

      true ->
        business_nonce_request(state, node, phone)
    end
  end

  defp business_nonce_request(state, node, phone) do
    nonce = "nonce-" <> random_suffix() <> "-" <> random_suffix()
    :ok = Store.put(:config, "business_nonce:" <> phone, nonce)

    notif =
      Codec.node(
        "notification",
        %{
          "id" => "biz-" <> random_suffix(),
          "type" => "business",
          "from" => @server_jid,
          "to" => state.jid || "",
          "t" => Integer.to_string(System.system_time(:second))
        },
        [Codec.bin_node("wa_ad_account_nonce", %{}, nonce)]
      )

    state = push_out(state, notif)

    {:ok,
     push_iq_result(state, node, [
       Codec.node("result", %{"status" => "Success"})
     ])}
  end

  defp business_token_exchange(state, node, child, phone) do
    code = text_content(Codec.child(child, "code")) || ""
    stored = Store.get(:config, "business_nonce:" <> phone)

    if is_binary(stored) and stored == code do
      :ok = Store.delete(:config, "business_nonce:" <> phone)

      {:ok,
       push_iq_result(state, node, [
         Codec.bin_node("access_token", %{}, "privwa_business_token_" <> phone),
         Codec.node("business_person", %{"id" => phone})
       ])}
    else
      error =
        Codec.node(
          "iq",
          %{
            "type" => "error",
            "id" => attr(node, "id") || "",
            "from" => @server_jid
          },
          [Codec.node("error", %{"code" => "432", "text" => "incorrect nonce"})]
        )

      {:ok, push_out(state, error)}
    end
  end

  # <iq type=get xmlns=fb:thrift_iq><order op="get" id=…><token>…</token></order>
  defp order_iq(state, node, child) do
    order_id = attr(child, "id") || ""
    now = System.system_time(:second)

    order =
      Codec.node(
        "order",
        %{"id" => order_id, "creation_ts" => Integer.to_string(now)},
        [
          Codec.node("price", %{}, [
            Codec.text_node("subtotal", %{}, "0"),
            Codec.text_node("total", %{}, "0"),
            Codec.text_node("currency", %{}, "USD"),
            Codec.text_node("price_status", %{}, "ok")
          ]),
          Codec.node("catalog", %{}, [Codec.text_node("id", %{}, "")])
        ]
      )

    {:ok, push_iq_result(state, node, [order])}
  end

  ## ── w:biz ────────────────────────────────────────────────────────────

  def handle_biz_iq(state, node, child) do
    tags = Codec.children(node) |> Enum.map(& &1["tag"])

    cond do
      child["tag"] == "privacy" ->
        biz_privacy_iq(state, node, child)

      attr(node, "type") == "set" and child["tag"] in ["business_profile", "cover_photo"] ->
        handle_business_profile_iq(state, node, child)

      child["tag"] == "verified_name" ->
        # HandleBusinessNameChange: verified-name hash lookup.
        jid = attr(child, "jid") || ""
        {:ok, push_iq_result(state, node, [Codec.node("verified_name", %{"jid" => jid})])}

      Enum.any?(tags, &(&1 in ["participants", "use_ad_account", "pending_campaigns"])) ->
        # GetSMBMeteredMessagingCheckout: zero cost, empty quota, valid offer.
        smb_metered_checkout(state, node)

      true ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  defp smb_metered_checkout(state, node) do
    children = [
      Codec.node("cost", %{
        "before_tax" => "0",
        "tax" => "0",
        "offset" => "0",
        "currency" => "USD",
        "base" => "0",
        "base_formatted" => "0.00",
        "discount_percent" => "0",
        "before_discount" => "0",
        "before_discount_formatted" => "0.00"
      }),
      Codec.node("integrity", %{"is_eligible" => "false"}),
      Codec.node("account_balance", %{"billing" => "0", "available" => "0", "offset" => "0"}),
      Codec.node("discounts", %{}),
      Codec.node("quota", %{
        "remaining" => "0",
        "total_monthly" => "0",
        "single_credits" => "0",
        "total_available_credits" => "0"
      }),
      Codec.node("offer_status", %{"value" => "valid"})
    ]

    {:ok, push_iq_result(state, node, children)}
  end

  # Business settings privacy (smb_data_sharing_with_meta_consent).
  defp biz_privacy_iq(state, node, child) do
    phone = state.phone || phone_part(state.jid || "")
    key = "biz_privacy:" <> phone
    type = attr(node, "type") || "get"
    stored = Store.get(:config, key) || %{"value" => "false", "version" => 0}

    if type == "set" do
      consent =
        case Codec.child(child, "smb_data_sharing_with_meta_consent") do
          nil -> nil
          c -> c
        end

      updated =
        case consent do
          nil ->
            stored

          c ->
            %{
              "value" => attr(c, "value") || stored["value"] || "false",
              "version" => parse_int(attr(c, "version"), (stored["version"] || 0) + 1)
            }
        end

      :ok = Store.put(:config, key, updated)
      state = notify_biz_privacy(state, phone, updated)
      {:ok, push_iq_result(state, node, [biz_privacy_node(updated)])}
    else
      {:ok, push_iq_result(state, node, [biz_privacy_node(stored)])}
    end
  end

  defp biz_privacy_node(map) do
    Codec.node("privacy", %{
      "value" => map["value"] || "false",
      "version" => Integer.to_string(map["version"] || 0)
    })
  end

  defp notify_biz_privacy(state, phone, map) do
    case WA.Core.Accounts.get_account(phone) do
      nil ->
        state

      account ->
        now = Integer.to_string(System.system_time(:second))

        Enum.reduce(account.devices || %{}, state, fn {idx, _d}, acc ->
          dev = WA.Core.Accounts.device_jid(phone, idx)

          if dev == state.jid do
            acc
          else
            notif =
              Codec.node(
                "notification",
                %{
                  "id" => "bizp-" <> random_suffix(),
                  "type" => "business",
                  "from" => @server_jid,
                  "to" => dev,
                  "t" => now
                },
                [biz_privacy_node(map)]
              )

            {:ok, acc} = deliver_one(acc, notif, dev)
            acc
          end
        end)
    end
  end

  ## ── w:biz:catalog IQs (Web product list / signed user info) ──────────

  def handle_biz_catalog_iq(state, node, child) do
    case child["tag"] do
      "product_list" ->
        jid = attr(child, "jid") || ""

        ids =
          Codec.children(child)
          |> Enum.filter(&(&1["tag"] == "id"))
          |> Enum.map(&(text_content(&1) || ""))

        catalog = catalog_for(jid)
        by_id = Map.new(catalog["products"] || [], fn p -> {to_string(p["id"]), p} end)

        products =
          ids
          |> Enum.map(fn id ->
            case Map.get(by_id, id) do
              nil ->
                nil

              p ->
                Codec.node("product", %{
                  "id" => to_string(p["id"] || ""),
                  "name" => p["name"] || "",
                  "price" => to_string(p["price"] || "0"),
                  "currency" => p["currency"] || "USD"
                })
            end
          end)
          |> Enum.reject(&is_nil/1)

        {:ok, push_iq_result(state, node, [Codec.node("product_list", %{}, products)])}

      "signed_user_info" ->
        jid = attr(child, "biz_jid") || ""
        {:ok, push_iq_result(state, node, [Codec.node("signed_user_info", %{"biz_jid" => jid})])}

      _ ->
        {:ok, push_iq_result(state, node, [])}
    end
  end

  def handle_business_profile_iq(state, node, child) do
    if attr(node, "type") == "set" do
      profile = Codec.child(child, "profile") || child
      jid = attr(profile, "jid") || attr(child, "jid") || state.jid || ""
      owner = strip_device(jid)
      stored = Store.get(:config, "business_profile:" <> owner) || %{}

      updated =
        Enum.reduce(["address", "email", "description"], stored, fn key, acc ->
          case Codec.child(profile, key) do
            nil -> acc
            c -> Map.put(acc, key, text_content(c) || "")
          end
        end)

      # Websites are repeated <website> nodes (may be a single empty node to clear).
      website_nodes = Codec.children(profile) |> Enum.filter(&(&1["tag"] == "website"))

      updated =
        if website_nodes != [] do
          sites =
            website_nodes
            |> Enum.map(&(text_content(&1) || ""))
            |> Enum.reject(&(&1 == ""))

          Map.put(updated, "websites", sites)
        else
          updated
        end

      updated =
        case Codec.child(profile, "business_hours") do
          nil ->
            updated

          hours ->
            configs =
              Codec.children(hours)
              |> Enum.filter(&(&1["tag"] == "business_hours_config"))
              |> Enum.map(fn c -> c["attrs"] || %{} end)

            updated
            |> Map.put("business_hours_timezone", attr(hours, "timezone") || "UTC")
            |> Map.put("business_hours", configs)
        end

      updated =
        case Codec.child(profile, "cover_photo") do
          nil ->
            updated

          c ->
            op = attr(c, "op") || "update"
            id = attr(c, "id") || ""

            if op == "delete" or id == "" do
              Map.delete(updated, "cover_photo")
            else
              Map.put(updated, "cover_photo", id)
            end
        end

      :ok = Store.put(:config, "business_profile:" <> owner, updated)
      {:ok, push_iq_result(state, node, [])}
    else
      profile_child = Codec.child(child, "profile")
      jid = (profile_child && attr(profile_child, "jid")) || state.jid || ""
      owner = strip_device(jid)
      stored = Store.get(:config, "business_profile:" <> owner) || %{}

      websites =
        case stored["websites"] do
          sites when is_list(sites) ->
            sites

          _ ->
            case stored["website"] do
              w when is_binary(w) and w != "" -> [w]
              _ -> []
            end
        end

      website_nodes =
        Enum.map(websites, fn w -> Codec.text_node("website", %{}, w) end)

      hours_configs =
        (stored["business_hours"] || [])
        |> Enum.map(fn attrs -> Codec.node("business_hours_config", attrs) end)

      # WA Web's parser calls contentString() on present <address>/<email>/
      # <description>, which throws on empty content — only send non-empty.
      text_children =
        [
          {"address", stored["address"]},
          {"email", stored["email"]},
          {"description", stored["description"]}
        ]
        |> Enum.filter(fn {_t, v} -> is_binary(v) and v != "" end)
        |> Enum.map(fn {t, v} -> Codec.text_node(t, %{}, v) end)

      profile =
        Codec.node(
          "profile",
          %{"jid" => jid, "tag" => attr(profile_child, "tag") || "1"},
          text_children ++
            website_nodes ++
            cover_photo_node(stored) ++
            [
              Codec.node(
                "business_hours",
                %{"timezone" => stored["business_hours_timezone"] || "UTC"},
                hours_configs
              ),
              Codec.node("categories", %{}, []),
              Codec.node("profile_options", %{}, []),
              Codec.node("aea_account_type", %{"value" => ""})
            ]
        )

      {:ok,
       push_iq_result(state, node, [
         Codec.node("business_profile", %{"v" => "244"}, [profile])
       ])}
    end
  end

  ## ── Business catalog MEX queries ─────────────────────────────────────

  def mex_dispatch(query_id, vars, state) do
    phone = state.phone || phone_part(state.jid || "")

    cond do
      Map.has_key?(@catalog_queries, query_id) ->
        catalog_query(Map.get(@catalog_queries, query_id), vars, state)

      query_id == @mex_merchant_compliance_get ->
        info =
          Store.get(:config, "merchant_compliance:" <> phone) || default_merchant_compliance()

        %{
          "xfb_whatsapp_biz_merchant_compliance_info" => %{"merchant_info" => info}
        }

      query_id == @mex_merchant_compliance_set ->
        info =
          get_in(vars, ["input", "merchant_info"]) || default_merchant_compliance()

        :ok = Store.put(:config, "merchant_compliance:" <> phone, info)

        %{
          "xfb_whatsapp_biz_merchant_set_compliance_info" => %{
            "__typename" => "WhatsAppBizMerchantComplianceInfo",
            "merchant_info" => info
          }
        }

      query_id == @mex_query_order ->
        %{
          "xwa_checkout_get_order_info" => %{
            "order" => %{
              "creation_time_stamp" => Integer.to_string(System.system_time(:second)),
              "price_details" => %{
                "currency" => "USD",
                "subtotal_amount" => "0",
                "total_amount" => "0"
              },
              "products" => []
            }
          }
        }

      query_id == "26486627094287046" ->
        # BizCreateOrder
        input = parse_map(vars["input"]) || %{}
        order_id = "order-" <> random_suffix()
        entry = %{"order_id" => order_id, "input" => input, "ts" => System.system_time(:second)}
        stored = Store.get(:config, "business_orders:" <> phone) || []
        :ok = Store.put(:config, "business_orders:" <> phone, Enum.take([entry | stored], 100))

        %{
          "xwa_checkout_place_order" => %{
            "order" => %{
              "order_id" => order_id,
              "price" => %{
                "currency" => "USD",
                "price_status" => "ok",
                "subtotal_amount" => "0",
                "total_amount" => "0"
              },
              "token" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
            }
          }
        }

      query_id in ["26266473919627648", "26869203922665622"] ->
        %{
          "whatsapp_catkit_typeahead_proxy" => %{
            "categories" => [],
            "not_a_biz" => %{"display_name" => "", "id" => ""}
          }
        }

      query_id == "25362864436721857" ->
        %{"xwa_whatsapp_get_pricing_tiers" => %{"price_tiers" => []}}

      query_id == "24491258413796282" ->
        %{"xwa_whatsapp_smb_get_profile_linkshims" => []}

      query_id == "WAWebBizGraphQLRefreshCartJobQuery" ->
        %{
          "xwa_checkout_refresh_cart" => %{
            "cart" => %{
              "price_details" => %{
                "currency" => "USD",
                "price_status" => "ok",
                "subtotal_amount" => "0",
                "total_amount" => "0"
              },
              "products" => []
            }
          }
        }

      query_id == "29139727815639514" ->
        %{"xwa_product_catalog_get_categories" => %{"categories" => []}}

      query_id == "27419506181072609" ->
        %{
          "xwa_whatsapp_catalog_report_product" => %{
            "__typename" => "XWA2CatalogReportProduct",
            "success" => "true"
          }
        }

      query_id == "26652989367627867" ->
        # EditBizProfile: merge profile fields into stored business profile
        input = parse_map(vars["input"]) || %{}
        key = "business_profile:" <> phone
        existing = Store.get(:config, key) || %{}

        updated =
          Map.merge(
            existing,
            Map.take(input, [
              "address",
              "email",
              "description",
              "websites",
              "business_hours_config",
              "cover_photo"
            ])
          )

        :ok = Store.put(:config, key, updated)
        %{"edit_wa_web_biz_profile" => "SUCCESS"}

      query_id == "34963438739971331" ->
        %{"whatsapp_maps_typeahead" => %{"items" => []}}

      query_id == "30500569736210881" ->
        %{
          "xfb_wa_biz_linked_accounts" => %{
            "linked_accounts" => %{
              "fb_page" => %{
                "ad_status" => %{"has_created_ad" => false},
                "display_name" => "",
                "id" => "",
                "profile_picture" => %{"url" => ""},
                "shown_on_profile" => ""
              },
              "wa_ad_identity" => %{"ad_status" => %{"has_created_ad" => false}, "id" => ""}
            }
          }
        }

      query_id == "29287866797515897" ->
        %{"eligible_pages_for_whatsapp_linking" => %{"nodes" => []}}

      true ->
        nil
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

  defp default_merchant_compliance do
    %{
      "entity_name" => "",
      "entity_type" => "",
      "is_registered" => false,
      "entity_type_custom" => "",
      "customer_care_details" => %{
        "email" => "",
        "landline_number" => 0,
        "mobile_number" => 0
      },
      "grievance_officer_details" => %{
        "name" => "",
        "email" => "",
        "landline_number" => 0,
        "mobile_number" => 0
      }
    }
  end

  def catalog_for(jid) do
    phone = phone_part(jid || "")
    Store.get(:config, "business_catalog:" <> phone) || %{"products" => [], "collections" => []}
  end

  def put_catalog(jid, catalog) when is_map(catalog) do
    phone = phone_part(jid || "")
    Store.put(:config, "business_catalog:" <> phone, catalog)
  end

  defp catalog_query(:catalog, vars, _state) do
    req = get_in(vars, ["request", "product_catalog"]) || %{}
    jid = req["jid"] || ""
    catalog = catalog_for(jid)
    products = Enum.map(catalog["products"] || [], &product_json/1)

    %{
      "xwa_product_catalog_get_product_catalog" => %{
        "product_catalog" => %{"products" => products, "paging" => %{}}
      }
    }
  end

  defp catalog_query(:product, vars, _state) do
    req = get_in(vars, ["request", "product"]) || %{}
    jid = req["jid"] || ""
    product_id = req["product_id"] || ""
    catalog = catalog_for(jid)

    product =
      Enum.find(catalog["products"] || [], fn p -> to_string(p["id"]) == to_string(product_id) end)

    %{
      "xwa_product_catalog_get_product" => %{
        "product_catalog" => %{"product" => product && product_json(product)}
      }
    }
  end

  defp catalog_query(:product_list, vars, _state) do
    req = get_in(vars, ["request", "product_list"]) || %{}
    jid = req["jid"] || ""
    ids = (req["products"] || []) |> Enum.map(fn p -> p["id"] end)
    catalog = catalog_for(jid)
    by_id = Map.new(catalog["products"] || [], fn p -> {to_string(p["id"]), p} end)

    products =
      Enum.map(ids, fn id ->
        case Map.get(by_id, to_string(id)) do
          nil -> nil
          p -> product_json(p)
        end
      end)
      |> Enum.reject(&is_nil/1)

    %{
      "xwa_product_catalog_get_product_list" => %{
        "product_list" => %{"products" => products}
      }
    }
  end

  defp catalog_query(:collections, vars, _state) do
    req = get_in(vars, ["request", "collections"]) || %{}
    jid = req["biz_jid"] || ""
    catalog = catalog_for(jid)
    collections = Enum.map(catalog["collections"] || [], &collection_json(&1, catalog))

    %{
      "xwa_product_catalog_get_collections" => %{
        "collections" => collections,
        "paging" => %{}
      }
    }
  end

  defp catalog_query(:single_collection, vars, _state) do
    req = get_in(vars, ["request", "collection"]) || %{}
    jid = req["biz_jid"] || ""
    id = req["id"] || ""
    catalog = catalog_for(jid)

    collection =
      Enum.find(catalog["collections"] || [], fn c -> to_string(c["id"]) == to_string(id) end)

    %{
      "xwa_product_catalog_get_single_collection" => %{
        "collection" => collection && collection_json(collection, catalog),
        "paging" => %{}
      }
    }
  end

  defp collection_json(collection, catalog) do
    by_id = Map.new(catalog["products"] || [], fn p -> {to_string(p["id"]), p} end)

    products =
      (collection["product_ids"] || collection["products"] || [])
      |> Enum.map(fn id ->
        case Map.get(by_id, to_string(id)) do
          nil -> nil
          p -> product_json(p)
        end
      end)
      |> Enum.reject(&is_nil/1)

    %{
      "id" => to_string(collection["id"] || ""),
      "name" => collection["name"] || "",
      "products" => products,
      "status_info" => %{"status" => collection["status"] || "APPROVED"}
    }
  end

  defp product_json(p) do
    %{
      "id" => to_string(p["id"] || ""),
      "name" => p["name"] || "",
      "description" => p["description"] || "",
      "price" => to_string(p["price"] || "0"),
      "currency" => p["currency"] || "USD",
      "url" => p["url"] || "",
      "retailer_id" => p["retailer_id"] || "",
      "is_hidden" => p["is_hidden"] == true,
      "is_sanctioned" => false,
      "media" => %{"images" => p["images"] || []},
      "status_info" => %{"status" => p["status"] || "ACTIVE", "can_appeal" => false}
    }
  end

  # <cover_photo> content must be a valid URL (WA Web runs new URL(content));
  # omit the node entirely unless we have one.
  defp cover_photo_node(%{"cover_photo" => url}) when is_binary(url) do
    if String.starts_with?(url, "http://") or String.starts_with?(url, "https://") do
      [Codec.text_node("cover_photo", %{"id" => url}, url)]
    else
      []
    end
  end

  defp cover_photo_node(_), do: []
end
