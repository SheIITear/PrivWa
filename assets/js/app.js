// If you want to use Phoenix channels, run `mix help phx.gen.channel`
// to get started and then uncomment the line below.
// import "./user_socket.js"

// You can include dependencies in two ways.
//
// The simplest option is to put them in assets/vendor and
// import them using relative paths:
//
//     import "../vendor/some-package.js"
//
// Alternatively, you can `npm install some-package --prefix assets` and import
// them using a path starting with the package name:
//
//     import "some-package"
//
// If you have dependencies that try to import CSS, esbuild will generate a separate `app.css` file.
// To load it, simply add a second `<link>` to your `root.html.heex` file.

// Include phoenix_html to handle method=PUT/DELETE in forms and buttons.
import "phoenix_html"
// Establish Phoenix Socket and LiveView configuration.
import {Socket} from "phoenix"
import {LiveSocket} from "phoenix_live_view"
import {hooks as colocatedHooks} from "phoenix-colocated/privwa"
import topbar from "../vendor/topbar"

// Shows the values under the pointer on the Overview traffic chart. The server
// draws the lines; data-points holds [received, sent] in KB/s, newest last.
const SLOTS = 60
const SECONDS_PER_SLOT = 5
const TrafficChart = {
  mounted() {
    this.onMove = e => {
      const box = this.el.getBoundingClientRect()
      this.slot = Math.round(((e.clientX - box.left) / box.width) * (SLOTS - 1))
      this.draw()
    }
    this.onLeave = () => { this.slot = null; this.draw() }
    this.el.addEventListener("pointermove", this.onMove)
    this.el.addEventListener("pointerleave", this.onLeave)
  },
  updated() { this.draw() },
  draw() {
    const cursor = this.el.querySelector("[data-cursor]")
    const readout = this.el.querySelector("[data-readout]")
    const points = JSON.parse(this.el.dataset.points)
    const point = this.slot == null ? null : points[this.slot - (SLOTS - points.length)]
    cursor.hidden = readout.hidden = !point
    if (!point) return

    const left = (this.slot / (SLOTS - 1)) * 100
    const ago = (SLOTS - 1 - this.slot) * SECONDS_PER_SLOT
    const when = ago === 0 ? "Now" : ago < 60 ? `${ago}s ago` : `${Math.floor(ago / 60)}m ${ago % 60}s ago`
    cursor.style.left = `${left}%`
    readout.style.left = left < 50 ? `calc(${left}% + 10px)` : "auto"
    readout.style.right = left < 50 ? "auto" : `calc(${100 - left}% + 10px)`
    readout.innerText = `${when}\nReceived ${point[0].toFixed(1)} KB/s\nSent ${point[1].toFixed(1)} KB/s`
  }
}

// Holds back new Live traffic rows while the mouse is over the list, so the row
// being aimed at does not move.
const HoldOnHover = {
  mounted() {
    const hold = held => e => { if (e.pointerType === "mouse") this.pushEvent("hold_traffic", {held}) }
    this.el.addEventListener("pointerenter", hold(true))
    this.el.addEventListener("pointerleave", hold(false))
  }
}

const csrfToken = document.querySelector("meta[name='csrf-token']").getAttribute("content")
const liveSocket = new LiveSocket("/live", Socket, {
  longPollFallbackMs: 2500,
  params: {_csrf_token: csrfToken},
  hooks: {...colocatedHooks, TrafficChart, HoldOnHover},
})

// Show progress bar on live navigation and form submits
const accent = getComputedStyle(document.documentElement).getPropertyValue("--pw-accent").trim() || "#f472b6"
topbar.config({barColors: {0: accent}, shadowColor: "rgba(0, 0, 0, .3)"})
window.addEventListener("phx:page-loading-start", _info => topbar.show(300))
window.addEventListener("phx:page-loading-stop", _info => topbar.hide())

// Close the phone menu after choosing a page. Clicking the button keeps the
// open state in LiveView, so the next server update does not undo it.
window.addEventListener("phx:navigate", () => {
  const button = document.getElementById("menu-button")
  if (button?.getAttribute("aria-expanded") === "true") button.click()
})

// connect if there are any LiveViews on the page
liveSocket.connect()

// expose liveSocket on window for web console debug logs and latency simulation:
// >> liveSocket.enableDebug()
// >> liveSocket.enableLatencySim(1000)  // enabled for duration of browser session
// >> liveSocket.disableLatencySim()
window.liveSocket = liveSocket

// The lines below enable quality of life phoenix_live_reload
// development features:
//
//     1. stream server logs to the browser console
//     2. click on elements to jump to their definitions in your code editor
//
if (process.env.NODE_ENV === "development") {
  window.addEventListener("phx:live_reload:attached", ({detail: reloader}) => {
    // Enable server log streaming to client.
    // Disable with reloader.disableServerLogs()
    reloader.enableServerLogs()

    // Open configured PLUG_EDITOR at file:line of the clicked element's HEEx component
    //
    //   * click with "c" key pressed to open at caller location
    //   * click with "d" key pressed to open at function component definition location
    let keyDown
    window.addEventListener("keydown", e => keyDown = e.key)
    window.addEventListener("keyup", _e => keyDown = null)
    window.addEventListener("click", e => {
      if(keyDown === "c"){
        e.preventDefault()
        e.stopImmediatePropagation()
        reloader.openEditorAtCaller(e.target)
      } else if(keyDown === "d"){
        e.preventDefault()
        e.stopImmediatePropagation()
        reloader.openEditorAtDef(e.target)
      }
    }, true)

    window.liveReloader = reloader
  })
}

