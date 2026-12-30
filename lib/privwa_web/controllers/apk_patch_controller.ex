defmodule PrivWaWeb.ApkPatchController do
  use PrivWaWeb, :controller

  alias PrivWa.ApkJobs

  def create(conn, params) do
    uploads = collect_uploads(params)

    if uploads == [] do
      conn |> put_status(400) |> json(%{error: "Upload at least one stock WhatsApp .apk file (field name: files or apks)"})
    else
      case ApkJobs.start_job(uploads) do
        {:ok, id} ->
          if params["html"] do
            redirect(conn, to: "/api/apk/jobs/#{id}/page")
          else
            conn
            |> put_status(202)
            |> json(%{
              job_id: id,
              status: "running",
              status_url: "/api/apk/jobs/#{id}",
              download_url: "/api/apk/jobs/#{id}/download",
              base_download_url: "/api/apk/jobs/#{id}/download?type=base"
            })
          end

        other ->
          conn |> put_status(500) |> json(%{error: "Could not start patch job", detail: inspect(other)})
      end
    end
  end

  def show(conn, %{"id" => id}) do
    case ApkJobs.get_job(id) do
      nil ->
        conn |> put_status(404) |> json(%{error: "job not found"})

      job ->
        download_base = "/api/apk/jobs/#{id}/download"
        job =
          job
          |> Map.put("download_url", download_base)
          |> Map.put("base_download_url", download_base <> "?type=base")
          |> Map.put("file_urls", Enum.map(job["apks"] || [], fn name -> %{name: name, url: "/api/apk/jobs/#{id}/file/#{name}"} end))

        json(conn, job)
    end
  end

  def download(conn, %{"id" => id} = params) do
    case ApkJobs.download_target(id, params["type"]) do
      {:ok, path, filename, ctype} ->
        send_download(conn, {:file, path}, filename: filename, content_type: ctype)

      :error ->
        conn |> put_status(404) |> json(%{error: "patched file not ready or job not found"})
    end
  end

  def page(conn, %{"id" => id}) do
    case ApkJobs.get_job(id) do
      nil ->
        conn |> put_status(404) |> put_resp_content_type("text/html") |> send_resp(404, "<h1>Job not found</h1>")

      job ->
        status = job["status"]
        refresh = if status == "running", do: ~s(<meta http-equiv="refresh" content="3">), else: ""

        body =
          case status do
            "done" ->
              links =
                for name <- job["apks"] || [] do
                  ~s(<li style="margin:6px 0"><a href="/api/apk/jobs/#{id}/file/#{name}">#{Plug.HTML.html_escape(name)}</a></li>)
                end

              base_btn =
                if job["base_apk"] do
                  ~s(<a class="btn" href="/api/apk/jobs/#{id}/download?type=base">Download patched APK</a> )
                else
                  ""
                end

              """
              <h1>Patched APK ready</h1>
              <p>Download your patched PrivWa build below.</p>
              <p>#{base_btn}<a class="btn secondary" href="/api/apk/jobs/#{id}/download">Download all APKs (.zip)</a></p>
              <h3>Files</h3><ul>#{Enum.join(links, "")}</ul>
              <p><a href="/">Back to dashboard</a></p>
              """

            "error" ->
              """
              <h1 style="color:#ff6166">Patching failed</h1>
              <p>#{Plug.HTML.html_escape(job["message"] || "Unknown error")}</p>
              <pre>#{Plug.HTML.html_escape(job["log_tail"] || "")}</pre>
              <p><a href="/">Back to dashboard</a></p>
              """

            _ ->
              """
              <h1>Patching your APK…</h1>
              <p>This page refreshes automatically. Apktool rebuild usually takes 1–3 minutes.</p>
              <pre>#{Plug.HTML.html_escape(job["log_tail"] || "")}</pre>
              """
          end

        html = """
        <!doctype html><html><head><meta charset="utf-8"><title>PrivWa APK Patcher</title>#{refresh}
        <style>
          body{font-family:system-ui,sans-serif;background:#000;color:#ededed;max-width:820px;margin:40px auto;padding:0 20px}
          pre{background:#0a0a0a;border:1px solid #333;padding:14px;border-radius:10px;overflow:auto;max-height:340px;font-size:12px}
          .btn{display:inline-block;background:#ededed;color:#0a0a0a;font-weight:500;text-decoration:none;padding:9px 14px;border-radius:6px;margin:4px 6px 4px 0}
          .btn.secondary{background:#1a1a1a;color:#ededed}
          a{color:#ededed}
        </style></head><body>#{body}</body></html>
        """

        conn |> put_resp_content_type("text/html") |> send_resp(200, html)
    end
  end

  def file(conn, %{"id" => id, "name" => name}) do
    case ApkJobs.single_file_target(id, name) do
      {:ok, path, fname} ->
        send_download(conn, {:file, path}, filename: fname, content_type: "application/vnd.android.package-archive")

      :error ->
        conn |> put_status(404) |> json(%{error: "file not found"})
    end
  end

  defp collect_uploads(params) do
    params
    |> Map.values()
    |> Enum.flat_map(fn
      %Plug.Upload{} = u -> [u]
      list when is_list(list) -> for(%Plug.Upload{} = u <- list, do: u)
      _ -> []
    end)
    |> Enum.filter(fn u -> is_binary(u.filename) and u.filename != "" end)
  end
end
