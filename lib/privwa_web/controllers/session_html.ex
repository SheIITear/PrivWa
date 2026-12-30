defmodule PrivWaWeb.SessionHTML do
  use PrivWaWeb, :html

  def new(assigns) do
    ~H"""
    <main class="min-h-dvh grid place-items-center px-5 py-10">
      <div class="w-full max-w-[320px]">
        <.logo class="h-11 w-auto mx-auto mb-6" />
        <h1 class="text-2xl font-semibold tracking-tight text-center">Sign in to PrivWa</h1>
        <form action={~p"/login"} method="post" class="mt-8">
          <input type="hidden" name="_csrf_token" value={get_csrf_token()} />
          <%!-- Not checked by the server. Password managers need a name to save. --%>
          <input type="text" name="username" value="admin" autocomplete="username" hidden />
          <label for="password" class="block text-sm mb-2">Password</label>
          <input
            id="password"
            type="password"
            name="password"
            required
            autofocus
            autocomplete="current-password"
            aria-invalid={@error && "true"}
            aria-describedby={@error && "password-error"}
            class="w-full pw-input px-3 h-10 text-base sm:text-sm"
          />
          <p :if={@error} id="password-error" role="alert" class="text-sm pw-danger-text mt-2">
            {@error}
          </p>
          <button type="submit" class="pw-btn-primary w-full h-10 mt-4">Sign in</button>
        </form>
      </div>
    </main>
    """
  end
end
