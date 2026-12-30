defmodule WA.Core.JID do
  @moduledoc """
  Fast WhatsApp JID primitives.

  A JID is `<user>[:<device>]@<server>`. The `is_*_jid/1` macros are guards
  expanded inline at the call site (no function call), and the parsing helpers
  use single-pass `:binary.match/2` scans instead of intermediate string
  splits.
  """

  @compile {:inline, user: 1, server: 1, strip_device: 1, device?: 1, device_index: 1, same_user?: 2}

  defguard is_group_jid(jid)
           when is_binary(jid) and byte_size(jid) >= 5 and
                  binary_part(jid, byte_size(jid) - 5, 5) == "@g.us"

  defguard is_lid_jid(jid)
           when is_binary(jid) and byte_size(jid) >= 4 and
                  binary_part(jid, byte_size(jid) - 4, 4) == "@lid"

  defguard is_pn_jid(jid)
           when is_binary(jid) and byte_size(jid) >= 15 and
                  binary_part(jid, byte_size(jid) - 15, 15) == "@s.whatsapp.net"

  @doc "User part before `:` or `@` (phone number, LID user id or group id)."
  def user(jid) when is_binary(jid) do
    case :binary.match(jid, [":", "@"]) do
      {pos, _} -> binary_part(jid, 0, pos)
      :nomatch -> jid
    end
  end

  def user(_), do: ""

  @doc "Server part after `@`, or nil when the JID has no server."
  def server(jid) when is_binary(jid) do
    case :binary.match(jid, "@") do
      {pos, 1} -> binary_part(jid, pos + 1, byte_size(jid) - pos - 1)
      :nomatch -> nil
    end
  end

  def server(_), do: nil

  @doc "JID without the `:device` suffix (`user@server`)."
  def strip_device(jid) when is_binary(jid) do
    case :binary.match(jid, ":") do
      {colon, 1} ->
        at =
          case :binary.match(jid, "@") do
            {pos, 1} when pos > colon -> pos
            _ -> byte_size(jid)
          end

        binary_part(jid, 0, colon) <> binary_part(jid, at, byte_size(jid) - at)

      :nomatch ->
        jid
    end
  end

  def strip_device(jid), do: jid

  @doc "True when the JID carries a `:device` suffix."
  def device?(jid) when is_binary(jid) do
    case :binary.match(jid, [":", "@"]) do
      {pos, 1} -> :binary.at(jid, pos) == ?:
      :nomatch -> false
    end
  end

  def device?(_), do: false

  @doc "Device index from the JID suffix, or 0 when none."
  def device_index(jid) when is_binary(jid) do
    case :binary.match(jid, [":", "@"]) do
      {pos, 1} ->
        if :binary.at(jid, pos) == ?: do
          rest = binary_part(jid, pos + 1, byte_size(jid) - pos - 1)

          digits =
            case :binary.match(rest, "@") do
              {at, 1} -> binary_part(rest, 0, at)
              :nomatch -> rest
            end

          case Integer.parse(digits) do
            {n, ""} when n >= 0 -> n
            _ -> 0
          end
        else
          0
        end

      :nomatch ->
        0
    end
  end

  def device_index(_), do: 0

  @doc "True when both JIDs refer to the same user (device suffix ignored)."
  def same_user?(a, b) when is_binary(a) and is_binary(b), do: user(a) == user(b)
  def same_user?(_, _), do: false

  @doc "True for `<id>@g.us` JIDs."
  def group?(jid), do: is_group_jid(jid)

  @doc "True for `<id>@lid` JIDs."
  def lid?(jid), do: is_lid_jid(jid)

  @doc "True for `<id>@s.whatsapp.net` JIDs."
  def pn?(jid), do: is_pn_jid(jid)
end
