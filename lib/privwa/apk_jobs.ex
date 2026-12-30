defmodule PrivWa.ApkJobs do
  @moduledoc """
  Runs PrivWa APK patch jobs from uploaded stock APKs in isolated temp dirs.

  State is persisted as status.json per job directory so both LiveView polling
  and HTTP API requests can read progress without shared mutable state.
  """

  require Logger

  @timeout_ms 900_000

  def root_dir, do: System.get_env("WA_APK_JOBS_DIR") || Path.join(System.tmp_dir!(), "privwa_apk_jobs")

  def job_dir(id), do: Path.join(root_dir(), id)

  def valid_id?(id), do: is_binary(id) and Regex.match?(~r/^[A-Za-z0-9_-]{8,64}$/, id)

  def start_job(uploads) when is_list(uploads) and uploads != [] do
    id = Base.url_encode64(:crypto.strong_rand_bytes(9), padding: false) |> String.replace("-", "A") |> String.slice(0, 14)
    dir = job_dir(id)
    input_dir = Path.join(dir, "input")
    out_dir = Path.join(dir, "out")
    File.mkdir_p!(input_dir)
    File.mkdir_p!(out_dir)

    saved =
      uploads
      |> Enum.reduce({[], MapSet.new()}, fn upload, {pairs, seen} ->
        fname =
          upload.filename
          |> to_string()
          |> Path.basename()
          |> String.replace(~r/[^A-Za-z0-9_.-]/, "_")
          |> ensure_apk_ext()

        fname = unique_name(fname, seen, 1)
        {[{upload, fname} | pairs], MapSet.put(seen, fname)}
      end)
      |> elem(0)
      |> Enum.reverse()
      |> Enum.map(fn {upload, fname} ->
        File.cp!(upload.path, Path.join(input_dir, fname))
        fname
      end)

    write_status(dir, %{"status" => "running", "files" => saved, "started_at" => DateTime.utc_now() |> DateTime.to_iso8601()})

    case Task.Supervisor.start_child(WA.TaskSupervisor, fn ->
           run_job(dir, input_dir, out_dir, saved)
         end) do
      {:ok, _pid} -> {:ok, id}
      {:error, reason} -> {:error, inspect(reason)}
    end
  end

  defp unique_name(fname, seen, n) do
    if MapSet.member?(seen, fname) do
      stem = String.replace(fname, ~r/\.apk$/i, "")
      unique_name("#{stem}_#{n}.apk", seen, n + 1)
    else
      fname
    end
  end

  defp ensure_apk_ext(name) do
    if String.ends_with?(String.downcase(name), ".apk"), do: name, else: name <> ".apk"
  end

  defp run_job(dir, input_dir, out_dir, saved) do
    patcher = patcher_path()
    python_name = System.get_env("WA_PYTHON_BIN") || "python3"
    python = System.find_executable(python_name) || raise "python executable not found: #{python_name}"

    api_url =
      System.get_env("WA_PATCHER_API_URL") ||
        ("http://127.0.0.1:" <> Integer.to_string(Application.get_env(:privwa, :http_port, 4000)))

    log_path = Path.join(dir, "patch.log")
    File.write!(log_path, "Patcher: #{patcher}\nInput files: #{inspect(saved)}\n\n")

    args = ["-S", patcher, "upload", "--input", input_dir, "--out", out_dir, "--api", api_url]
    env = [{~c"WA_SERVER_API", to_charlist(api_url)}, {~c"PYTHONUNBUFFERED", ~c"1"}]

    try do
      case run_port(python, args, env, log_path, @timeout_ms) do
        0 ->
          zip = Path.join(out_dir, "privwa_patched_apks.zip")
          base = Path.join(out_dir, "privwa_patched_base.apk")

          if File.exists?(zip) do
            apks = dir |> Path.join("out/apks/*.apk") |> Path.wildcard() |> Enum.map(&Path.basename/1) |> Enum.sort()
            write_status(dir, %{"status" => "done", "files" => saved, "apks" => apks, "zip" => File.exists?(zip), "base_apk" => File.exists?(base), "finished_at" => DateTime.utc_now() |> DateTime.to_iso8601()})
          else
            write_status(dir, %{"status" => "error", "message" => "Patcher exited 0 but zip not found", "log_tail" => log_tail(log_path)})
          end

        code ->
          write_status(dir, %{"status" => "error", "message" => "Patcher failed with exit code #{code}", "log_tail" => log_tail(log_path)})
      end
    rescue
      e ->
        write_status(dir, %{"status" => "error", "message" => Exception.message(e), "log_tail" => log_tail(log_path)})
    catch
      kind, reason ->
        write_status(dir, %{"status" => "error", "message" => "#{kind}: #{inspect(reason)}", "log_tail" => log_tail(log_path)})
    end
  end

  defp run_port(cmd, args, env, log_path, timeout_ms) do
    port =
      Port.open(
        {:spawn_executable, String.to_charlist(cmd)},
        [:binary, :exit_status, :stderr_to_stdout, args: Enum.map(args, &String.to_charlist/1), env: env]
      )

    loop_port(port, log_path, timeout_ms, System.monotonic_time(:millisecond))
  end

  defp loop_port(port, log_path, timeout_ms, start_ms) do
    elapsed = System.monotonic_time(:millisecond) - start_ms

    if elapsed >= timeout_ms do
      Port.close(port)
      File.write(log_path, "\n[!] Patcher timed out after #{timeout_ms}ms\n", [:append])
      -1
    else
      receive do
        {^port, {:data, chunk}} ->
          File.write(log_path, chunk, [:append])
          loop_port(port, log_path, timeout_ms, start_ms)

        {^port, {:exit_status, status}} ->
          status
      after
        max(timeout_ms - elapsed, 100) ->
          loop_port(port, log_path, timeout_ms, start_ms)
      end
    end
  end

  def get_job(id) do
    if valid_id?(id) do
      path = Path.join(job_dir(id), "status.json")

      case File.read(path) do
        {:ok, bin} ->
          case Jason.decode(bin) do
            {:ok, m} -> Map.put(m, "log_tail", log_tail(Path.join(job_dir(id), "patch.log")))
            _ -> %{"status" => "unknown"}
          end

        _ ->
          nil
      end
    end
  end

  def download_target(id, type) do
    if valid_id?(id) do
      base = Path.join([job_dir(id), "out", "privwa_patched_base.apk"])
      zip = Path.join([job_dir(id), "out", "privwa_patched_apks.zip"])

      cond do
        type == "base" and File.exists?(base) -> {:ok, base, "privwa-patched-base.apk", "application/vnd.android.package-archive"}
        type != "base" and File.exists?(zip) -> {:ok, zip, "privwa-patched-apks.zip", "application/zip"}
        true -> :error
      end
    else
      :error
    end
  end

  def single_file_target(id, name) do
    if valid_id?(id) and is_binary(name) and Regex.match?(~r/^[A-Za-z0-9_.-]+\.apk$/, name) and not String.contains?(name, "..") do
      path = Path.join([job_dir(id), "out", "apks", name])

      if File.exists?(path) do
        {:ok, path, name}
      else
        :error
      end
    else
      :error
    end
  end

  defp patcher_path do
    env = System.get_env("WA_APK_PATCHER")
    cfg = Application.get_env(:privwa, :apk_patcher_path)
    candidate = env || cfg || "/app/apk_patcher/patch_apk.py"

    if File.exists?(candidate) do
      candidate
    else
      dev = Path.expand("../../../pairing/android/patch_apk.py", __DIR__)
      if File.exists?(dev), do: dev, else: candidate
    end
  end

  defp write_status(dir, map) do
    path = Path.join(dir, "status.json")
    tmp = path <> ".tmp." <> Integer.to_string(System.unique_integer([:positive]))
    File.write!(tmp, Jason.encode!(map))
    File.rename!(tmp, path)
  end

  defp log_tail(path) do
    case File.read(path) do
      {:ok, bin} ->
        tail = binary_part(bin, max(0, byte_size(bin) - 6_000), min(byte_size(bin), 6_000))

        tail
        |> String.replace(~r/[^\P{C}\n\t]/u, "")
        |> then(fn s ->
          # Strip raw C0 control bytes except newline/tab (safe on non-UTF8 too).
          for <<b <- s>>, into: "" do
            if b >= 32 or b in [10, 9], do: <<b>>, else: ""
          end
          |> String.replace("\r", "")
          |> String.slice(0, 6000)
        end)
        |> then(fn s -> if String.valid?(s), do: s, else: "" end)

      _ ->
        ""
    end
  end
end
