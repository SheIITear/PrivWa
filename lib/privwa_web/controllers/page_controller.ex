defmodule PrivWaWeb.PageController do
  use PrivWaWeb, :controller

  def home(conn, _params) do
    render(conn, :home)
  end
end
