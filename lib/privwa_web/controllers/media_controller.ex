defmodule PrivWaWeb.MediaController do
  use PrivWaWeb, :controller

  alias WA.Features.Media

  alias WA.Core.Store
  @max_upload 128 * 1024 * 1024
  @chunk_prefix "#chunks:"

  def upload(conn, %{"path" => path}) do
    conn = fetch_query_params(conn)
    path_str = "/mms/" <> Enum.join(path, "/")
    token = List.last(path) || "blob"
    auth = (conn.query_params["auth"] || "local") |> to_string()
    host = Application.get_env(:privwa, :media_host, "127.0.0.1:4443")

    cond do
      is_binary(conn.query_params["resume"]) ->
        resume_response(conn, path_str, token, host, auth)

      is_binary(conn.query_params["final_hash"]) ->
        finalize_stream_upload(conn, path, path_str, token, auth, host)

      is_binary(conn.query_params["bytestart"]) or is_binary(conn.query_params["byteend"]) ->
        {:ok, body, conn} = read_body(conn, length: @max_upload)
        start = parse_int(conn.query_params["bytestart"], 0)
        :ok = store_chunk(path_str, start, body)
        send_resp(conn, 200, "")

      true ->
        {:ok, body, conn} = read_body(conn, length: @max_upload)
        :ok = Media.put(path_str, body, %{"type" => Enum.at(path, 0), "auth" => auth})
        upload_response(conn, path_str, token, host, auth)
    end
  end

  # Business cover photo upload: POST /pps/biz-cover-photo/<token>
  # Returns the JSON shape the business profile upload expects.
  def upload_pps(conn, %{"path" => path}) do
    conn = fetch_query_params(conn)
    {:ok, body, conn} = read_body(conn, length: @max_upload)
    path_str = "/pps/" <> Enum.join(path, "/")
    token = List.last(path) || "cover"
    _ = Media.put(path_str, body, %{"type" => "pps"})
    ts = Integer.to_string(System.system_time(:second))
    hmac = Base.encode64(:crypto.mac(:hmac, :sha256, "privwa", body))

    payload = %{
      "meta_hmac" => hmac,
      "fbid" => "cover-" <> token,
      "ts" => ts
    }

    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, JSON.encode!(payload))
  end

  def delete(conn, %{"path" => path}) do
    path_str = "/mms/" <> Enum.join(path, "/")
    _ = Media.delete(path_str)
    _ = Store.delete(:media, @chunk_prefix <> path_str)
    send_resp(conn, 200, "")
  end

  def download(conn, %{"path" => path}) do
    conn = fetch_query_params(conn)
    path_str = "/mms/" <> Enum.join(path, "/")

    case Media.get(path_str) do
      {:ok, bytes, _entry} ->
        conn
        |> put_resp_content_type("application/octet-stream")
        |> send_resp(200, bytes)

      :error ->
        conn
        |> put_resp_content_type("text/plain")
        |> send_resp(404, "not found")
    end
  end

  ## ── Streaming (chunked) upload ───────────────────────────────────────

  defp store_chunk(path_str, start, bytes) do
    key = @chunk_prefix <> path_str

    parts =
      case Store.get(:media, key) do
        %{"parts" => parts} when is_map(parts) -> parts
        _ -> %{}
      end

    :ok = Store.put(:media, key, %{"parts" => Map.put(parts, start, bytes)})
  end

  defp finalize_stream_upload(conn, path, path_str, token, auth, host) do
    key = @chunk_prefix <> path_str

    parts =
      case Store.get(:media, key) do
        %{"parts" => p} when is_map(p) -> p
        _ -> %{}
      end

    body =
      parts
      |> Enum.sort_by(fn {start, _bytes} -> start end)
      |> Enum.map(fn {_start, bytes} -> bytes end)
      |> IO.iodata_to_binary()

    expected = decode_hash(conn.query_params["final_hash"])

    if is_binary(expected) and byte_size(expected) == 32 and
         :crypto.hash(:sha256, body) != expected do
      conn
      |> put_resp_content_type("application/json")
      |> send_resp(415, JSON.encode!(%{"error" => "hash mismatch"}))
    else
      :ok = Media.put(path_str, body, %{"type" => Enum.at(path, 0), "auth" => auth})
      _ = Store.delete(:media, key)
      upload_response(conn, path_str, token, host, auth)
    end
  end

  defp decode_hash(value) when is_binary(value) do
    case Base.url_decode64(value, padding: true) do
      {:ok, bin} ->
        bin

      :error ->
        case Base.url_decode64(value, padding: false) do
          {:ok, bin} -> bin
          :error -> nil
        end
    end
  end

  defp decode_hash(_), do: nil

  defp parse_int(value, default) when is_binary(value) do
    case Integer.parse(value) do
      {n, _} -> n
      :error -> default
    end
  end

  defp parse_int(_value, default), do: default

  # Upload-progress probe (`?resume=1`): WA Web's uploader POSTs here before
  # uploading. 404 -> MediaNotFoundError, which its uploader catches to do a
  # normal upload; 200 with resume="complete" skips uploading and reuses the
  # stored blob. (A falsy `resume` in a 200 body is rejected as missing.)
  defp resume_response(conn, path_str, token, host, auth) do
    if match?({:ok, _, _}, Media.get(path_str)) do
      payload = upload_payload(path_str, token, host, auth)

      conn
      |> put_resp_content_type("application/json")
      |> send_resp(200, JSON.encode!(Map.put(payload, "resume", "complete")))
    else
      send_resp(conn, 404, "")
    end
  end

  defp upload_payload(path_str, token, _host, auth) do
    # The upload response's `url` must match the host advertised by the
    # media_conn IQ (`WA.Features.Media.url_host_for_state/1`), otherwise WA Web
    # rejects it ("Rejected media url: other_host").
    url_host = Media.url_host_for_state(%{})
    expiry = System.system_time(:second) + 3600

    oh =
      :crypto.mac(:hmac, :sha256, "privwa-direct-path", path_str <> auth)
      |> Base.url_encode64(padding: false)

    direct_path =
      path_str <>
        "?auth=" <>
        URI.encode_www_form(auth) <>
        "&oe=" <> Integer.to_string(expiry) <> "&oh=" <> oh

    %{
      "url" => Media.url_for(url_host, direct_path),
      "direct_path" => direct_path,
      "handle" => "handle-" <> token,
      "object_id" => token
    }
  end

  defp upload_response(conn, path_str, token, host, auth) do
    payload = upload_payload(path_str, token, host, auth)

    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, JSON.encode!(payload))
  end
end
