defmodule WA.Core.Ids do
  @moduledoc """
  Checksum-validated identifiers for the simulated WhatsApp namespace.

  Like card numbers, group ids and LIDs carry a Luhn check digit so that
  malformed or mistyped identifiers are rejected in O(1) before any table or
  DETS lookup (cheap negative lookups on hot paths such as stanza routing):

    * group id  : `1203630` + 8 random digits + 1 Luhn check digit (16 digits)
    * LID user  : 14 random digits (first digit 1..9) + 1 Luhn check digit
                  (15 digits)

  `valid_group_jid?/1` and `valid_lid_user?/1` are the fast validators used by
  `WA.Features.Groups` and `WA.Core.Accounts`.
  """

  @group_prefix "1203630"
  @group_id_len 16
  @group_body_len 8
  @lid_body_len 14

  @doc "True when `value` is a non-empty string of ASCII digits."
  def digits?(<<c, rest::binary>>) when c in ?0..?9, do: digits?(rest)
  def digits?(<<>>), do: true
  def digits?(_), do: false

  @doc "Digits of a binary, discarding every non-digit byte."
  def digits_only(bin) when is_binary(bin) do
    for <<c <- bin>>, c in ?0..?9, into: "", do: <<c>>
  end

  @doc "Luhn check digit for a digit-string body (without the check digit)."
  def luhn_check_digit(body) when is_binary(body) do
    sum = luhn_sum(body, byte_size(body) - 1, 0, 0, 0)
    rem(10 - rem(sum, 10), 10)
  end

  @doc "True when `number` is a non-empty digit string with a valid Luhn check digit."
  def valid_luhn?(number) when is_binary(number) do
    if number != "" and digits?(number) do
      rem(luhn_sum(number, byte_size(number) - 1, 0, 0, 1), 10) == 0
    else
      false
    end
  end

  def valid_luhn?(_), do: false

  ## ── Group ids ──────────────────────────────────────────────────────────

  @doc "Generate a checksum-valid group id (`1203630` + 8 digits + check digit)."
  def gen_group_id do
    body = @group_prefix <> random_digits(@group_body_len)
    body <> Integer.to_string(luhn_check_digit(body))
  end

  @doc "True when `id` is a well-formed, Luhn-valid group id."
  def valid_group_id?(<<@group_prefix, rest::binary>> = id) when byte_size(rest) == @group_id_len - byte_size(@group_prefix) do
    valid_luhn?(id)
  end

  def valid_group_id?(_), do: false

  @doc "True when `jid` is `<valid-group-id>@g.us`."
  def valid_group_jid?(<<id::binary-size(@group_id_len), "@g.us">>), do: valid_group_id?(id)
  def valid_group_jid?(_), do: false

  ## ── LID user ids ───────────────────────────────────────────────────────

  @doc "Generate a checksum-valid LID user id (14 digits + check digit, no leading zero)."
  def gen_lid_user do
    body = Integer.to_string(:rand.uniform(9)) <> random_digits(@lid_body_len - 1)
    String.to_integer(body <> Integer.to_string(luhn_check_digit(body)))
  end

  @doc """
  Deterministic LID for a phone number: same number always yields the same
  checksum-valid 15-digit LID (no storage, no mapping table). Derived from a
  SHA-256 of the digits so re-registering a number keeps its LID stable.
  """
  def derive_lid_user(phone) when is_binary(phone) do
    digits = digits_only(phone)

    <<n::unsigned-big-64, _::binary>> = :crypto.hash(:sha256, "wa-lid:" <> digits)
    body_int = rem(n, 90_000_000_000_000) + 10_000_000_000_000
    body = Integer.to_string(body_int)
    String.to_integer(body <> Integer.to_string(luhn_check_digit(body)))
  end

  @doc "True when `lid` (string or integer) is a Luhn-valid LID user id."
  def valid_lid_user?(lid) when is_integer(lid), do: valid_lid_user?(Integer.to_string(lid))

  def valid_lid_user?(<<first, _::binary>> = lid) when first != ?0 do
    byte_size(lid) == @lid_body_len + 1 and valid_luhn?(lid)
  end

  def valid_lid_user?(_), do: false

  ## ── Internals ──────────────────────────────────────────────────────────

  # Walks the binary right-to-left accumulating the Luhn sum; digits at even
  # `pos` are doubled when `parity` matches.
  defp luhn_sum(bin, idx, pos, sum, parity) when idx >= 0 do
    d = :binary.at(bin, idx) - ?0
    val = if rem(pos, 2) == parity, do: double(d), else: d
    luhn_sum(bin, idx - 1, pos + 1, sum + val, parity)
  end

  defp luhn_sum(_bin, _idx, _pos, sum, _parity), do: sum

  defp random_digits(n) do
    for _ <- 1..n, into: "", do: Integer.to_string(:rand.uniform(10) - 1)
  end

  defp double(d) do
    d2 = d * 2
    if d2 > 9, do: d2 - 9, else: d2
  end
end
