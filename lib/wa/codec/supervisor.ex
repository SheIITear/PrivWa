defmodule WA.Codec.Supervisor do
  @moduledoc "Pool of supervised Nim codec workers."
  use Supervisor

  @default_workers 6

  def start_link(_opts) do
    Supervisor.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @doc "Number of codec workers (WA_CODEC_WORKERS, default #{@default_workers})."
  def worker_count do
    case :persistent_term.get({__MODULE__, :worker_count}, nil) do
      nil -> parse_workers()
      count -> count
    end
  end

  @doc "Tuple of worker process names for O(1) round-robin selection."
  def worker_names do
    :persistent_term.get({__MODULE__, :worker_names})
  end

  @impl true
  def init(:ok) do
    executable = resolve_executable()
    count = parse_workers()
    names = List.to_tuple(for index <- 1..count, do: worker_name(index))
    :persistent_term.put({__MODULE__, :worker_count}, count)
    :persistent_term.put({__MODULE__, :worker_names}, names)

    children =
      for index <- 1..count do
        name = worker_name(index)

        %{
          id: {WA.Codec.Port, index},
          start: {WA.Codec.Port, :start_link, [[name: name, executable: executable]]},
          restart: :permanent
        }
      end

    Supervisor.init(children, strategy: :one_for_one)
  end

  def worker_name(index), do: :"#{__MODULE__}.Worker#{index}"

  defp parse_workers do
    case Integer.parse(System.get_env("WA_CODEC_WORKERS") || "") do
      {n, _} when n > 0 and n <= 32 -> n
      _ -> @default_workers
    end
  end

  # Works both in `mix phx.server` (priv symlinked into _build) and in OTP
  # releases (priv lives under lib/privwa-<vsn>/priv). :code.priv_dir/1
  # returns a charlist, so handle that rather than {:ok, dir}.
  defp resolve_executable do
    candidates =
      [
        Application.get_env(:privwa, :nim_codec_path),
        priv_path("bin/nim_codec"),
        Path.expand("../../../priv/bin/nim_codec", __DIR__)
      ]
      |> Enum.filter(&is_binary/1)

    Enum.find(candidates, &File.exists?/1) || hd(candidates)
  end

  defp priv_path(rel) do
    case :code.priv_dir(:privwa) do
      dir when is_list(dir) -> Path.join(List.to_string(dir), rel)
      _ -> nil
    end
  end
end
