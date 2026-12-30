defmodule PrivWaWeb.Dashboard.Groups do
  @moduledoc "Groups page: a searchable list, with one group's members beside it."
  use PrivWaWeb, :html
  import PrivWaWeb.Dashboard.Shared

  @page_size 100
  @member_limit 100

  def panel(assigns) do
    assigns =
      assign(assigns,
        rows: Enum.take(assigns.visible_groups, @page_size),
        selected: Enum.find(assigns.groups, &(id(&1) == assigns.selected_group))
      )

    ~H"""
    <div class={@selected && "pw-split"}>
      <div class={["space-y-4", @selected && "hidden lg:block"]}>
        <.search_input
          id="group-search"
          event="search_groups"
          value={@group_query}
          label="Search groups"
          placeholder="Search name, member or invite code"
        />

        <.empty :if={@rows == []}>
          {if @groups == [],
            do: "No groups yet. They appear here when someone creates one.",
            else: "No groups match."}
        </.empty>

        <div :if={@rows != []} class="pw-panel rounded-xl overflow-hidden">
          <div class="pw-group-row text-xs pw-muted-text py-2.5" aria-hidden="true">
            <span>Name</span>
            <span>Members</span>
            <span class="pw-col-wide">Restrictions</span>
            <span></span>
          </div>
          <ul class="border-t pw-border pw-divide">
            <li :for={g <- @rows}>
              <.link
                patch={~p"/?#{[tab: "groups", group: id(g)]}"}
                aria-current={@selected && @selected["jid"] == g["jid"] && "true"}
                class="pw-row pw-group-row py-3 text-sm"
              >
                <span class="font-medium min-w-0 break-words">{g["subject"]}</span>
                <span class="pw-muted-text tabular-nums">{length(members(g))}</span>
                <span class="pw-col-wide pw-muted-text">{restrictions(g)}</span>
                <span class="size-4 pw-dim-text"><.nav_icon name="chevron" /></span>
              </.link>
            </li>
          </ul>
        </div>
        <p :if={length(@visible_groups) > length(@rows)} class="text-sm pw-muted-text">
          Showing the first {length(@rows)} of {length(@visible_groups)}. Search to narrow the list.
        </p>
      </div>

      <.group_detail :if={@selected} group={@selected} />
    </div>
    """
  end

  defp group_detail(assigns) do
    {shown, hidden} = assigns.group |> members() |> Enum.split(@member_limit)
    assigns = assign(assigns, shown: shown, hidden: length(hidden))

    ~H"""
    <.detail id="group" title={@group["subject"]} close={~p"/?tab=groups"}>
      <p :if={@group["description"] not in [nil, ""]} class="text-sm pw-muted-text mt-2">
        {@group["description"]}
      </p>

      <div class="pw-divide mt-3">
        <.copy_row :if={@group["invite_code"]} label="Invite code" value={@group["invite_code"]} />
        <.copy_row label="Group JID" value={@group["jid"]} />
      </div>

      <h3 class="text-sm font-semibold mt-4">
        Members
        <span class="font-normal pw-muted-text tabular-nums ml-1">{length(@shown) + @hidden}</span>
      </h3>
      <ul class="pw-divide">
        <li :for={m <- @shown} class="flex items-center justify-between gap-3 py-2.5 text-sm">
          <span class="tabular-nums break-all">{number(m["jid"])}</span>
          <span class="pw-muted-text shrink-0">{role(m, @group)}</span>
        </li>
      </ul>
      <p :if={@hidden > 0} class="text-sm pw-muted-text py-2">and {@hidden} more</p>

      <button
        phx-click={JS.push_focus() |> JS.push("ask_delete_group")}
        phx-value-jid={@group["jid"]}
        phx-value-subject={@group["subject"]}
        class="pw-btn-danger w-full mt-4"
      >
        Delete group
      </button>
    </.detail>
    """
  end

  # The part of the JID before "@g.us", used in the URL.
  defp id(group), do: group["jid"] |> String.split("@") |> hd()

  defp members(group), do: group["participants"] || []

  defp role(member, group) do
    cond do
      member["role"] == "superadmin" or member["jid"] == group["creator"] -> "Creator"
      member["role"] == "admin" -> "Admin"
      true -> nil
    end
  end

  defp restrictions(group) do
    case {group["announce"], group["locked"]} do
      {true, true} -> "Only admins post and edit"
      {true, _} -> "Only admins post"
      {_, true} -> "Only admins edit"
      _ -> nil
    end
  end
end
