# PrivWa (PrivWA)

**Private WhatsApp protocol server** — a self-hosted, WhatsApp-compatible
protocol backend written in Elixir/Phoenix with a Nim codec.

Created by **ShellTear**.

> [!CAUTION]
> This project is not affiliated, associated, authorized, endorsed by, or in any way officially connected with WhatsApp or any of its subsidiaries or its affiliates.
> The official WhatsApp website can be found at whatsapp.com. "WhatsApp" as well as related names, marks, emblems and images are registered trademarks of their respective owners.
>
> The maintainers do not in any way condone the use of this application in practices that violate the Terms of Service of WhatsApp. The maintainers of this application call upon the personal responsibility of its users to use this application in a fair way, as it is intended to be used.
> Use at your own discretion.

PrivWa speaks the WhatsApp wire protocol closely enough for real clients to
connect and talk to each other through it:

- **Mobile primaries** (Android / iOS) over raw Noise TCP (`WA\x06\x03` / `WA\x05\x03`),
- **WhatsApp Web companions** over WebSocket (`/ws/chat`),
- **OTP / mobile registration** clients via the `/v2` HTTP endpoints.

It is a private relay / protocol sandbox: message payloads are end-to-end
encrypted between clients (Signal/Axolotl), and PrivWa routes, stores and
serves the protocol metadata (keys, prekey bundles, groups, privacy settings,
channels, catalogs, app-state, ...) around it.

---

## Table of contents

1. [Features](#features)
2. [Tech stack](#tech-stack)
3. [Architecture](#architecture)
4. [Quick start (Docker)](#quick-start-docker)
5. [Configuration](#configuration)
6. [Public API & endpoints](#public-api--endpoints)
7. [Local development](#local-development)
8. [Protocol & feature coverage](#protocol--feature-coverage)
9. [Security model](#security-model)
10. [Project layout](#project-layout)
11. [Testing](#testing)
12. [Credits](#credits)

---

## Features

### Transport & connection
- **Single-port multiplexer** (`WA.Transport.MuxListener`): one raw TCP port
  carries TLS (HTTPS/WSS), plain HTTP and the mobile Noise transport, routed by
  peeking the first bytes. No port juggling behind a tunnel or reverse proxy.
- **Noise handshake** (`WA.Noise`, `WA.Transport.Noise.Server`): XX, IK resume
  and XXfallback with curve25519, AES-GCM and SHA-256; Noise CA root pinning and
  per-device static key binding.
- **Automatic tunnel discovery** (`WA.Transport.Tunnel`): reads the public
  `host:port` published by the Pinggy/ngrok sidecar or a custom domain and
  advertises it through `/api/noise` and media URLs, so every device (mobile
  and web) can reach the server from anywhere.
- **WebSocket transport** (`/ws/chat`) and **raw TCP transport** (port 5222)
  share one session engine.

### Messaging & routing
- End-to-end encrypted 1:1 messages, group messages (sender keys / SKDM
  distribution), status broadcasts, channel/newsletter fan-out and reactions.
- Device-sent messages (`DeviceSentMessage`), receipts (delivery/read/played/
  view), chat state (typing/paused), presence, retry receipts and acks.
- Offline queue with per-device delivery, ephemeral expiry and queue drain on
  login; target existence checks prevent queueing for unknown devices.
- App-state sync (`SyncdSnapshot` / `SyncdPatch`) for all 5 collections with
  versioning, server-sync push and dirty-bit IQ.

### Accounts, keys & pairing
- Mobile OTP registration flow (`/v2/exist`, `/v2/code`, `/v2/register`, ...)
  with brute-force limits and single-use codes.
- Link-code companion pairing: server-simulated flow and primary-driven flow
  (`companion_hello` → `primary_hello` → `companion_finish` → `pair-device` →
  `pair-success`), companion removal and device notifications.
- Prekey bundles (signed prekeys, one-time prekeys), prekey digest/count/fetch,
  rotation and low-prekey notifications; signed-prekey uploads are validated
  with XEdDSA (`WA.Codec.verify_xeddsa/3`).
- Deterministic LID derivation (SHA-256 + Luhn), LID ↔ phone-number mapping
  and `lid-pn-mapping` notifications.

### Groups & communities
- Full `w:g2` group IQ surface: create, query, join by invite/approval, leave,
  participant add/remove/promote/demote, subject/description/settings
  (announce, locked, ephemeral, member-add mode, approval mode), invite
  codes/previews, group pictures, linked groups and sub-groups, community
  linking/unlinking, reports and revoke requests.
- `w:gp2` group notifications and `<ib><dirty>` pushes for resync.
- Group/community MEX operations (`WA.Session.Group.*`, `WA.Session.MEX.Group`).

### Privacy, status & identity
- Privacy settings (`privacy` IQ), disallowed lists, privacy tokens, orgs list,
  privacy-token notifications on change.
- Disappearing-message timers, status broadcast privacy, text statuses
  (usync + MEX), push notification config, dirty bits, opt-out lists,
  PSA-chat blocking, spam reports, private-stats credential shape, backup
  crypto, account-level IQs.
- Usernames (set/get/availability/PIN) with `mex` notifications.
- Blocks/unblocks (`blocklist`), QR links, terms of service.

### Channels (newsletters) & business
- Newsletter create/follow/unfollow/mute/update/delete, metadata/picture,
  message history, views/reactions, directory/search/recommended/similar,
  followers/subscribers, admin info and the full admin/pinning/insights/report
  MEX surface.
- Business profile, cover photo, catalog products/collections, orders,
  categories, price tiers, cart refresh, profile shimlinks, address
  autocomplete and linked Facebook page queries.

### Media
- Media connection info (`w:m`), chunked streaming upload/download/delete,
  profile/group pictures, channel pictures and business cover photos.
- Media served over HTTPS on the same public endpoint, with an ETS-backed
  media index for O(1) counts/lists.

### Events, sharing & compatibility
- Sharable events (`WA.Session.MEX.Event`): create/get/update/delete/list,
  RSVP, invitations, join links, invite-link rotation, place search, covers.
- MEX dispatcher (`WA.Session.MEX`) covering the full 243-operation catalog:
  operations with real server-side state are handled explicitly, the rest
  return typed empty response skeletons so clients stay happy.
- Compatibility surface tested against real Android/iOS primaries, WA Web
  companions and several open-source client implementations during
  development.

### Operations
- Web dashboard (LiveView, password sign-in) with sidebar sections:
  - **Overview** — public endpoint, anything waiting on you (pairing codes, OTP
    codes, errors, high CPU/memory), a 5-minute traffic chart and online accounts.
  - **System** — CPU, load and memory, uptime, stanza/codec totals, server
    process info and the largest BEAM processes.
  - **Accounts** — searchable list with online / messages-waiting filters; open
    an account to disconnect or unlink devices, clear its queue or delete it.
  - **Groups** — searchable group list; open a group for its members and invite
    code, or to delete it.
  - **Pairing & OTP** — pending pairing approvals, pending mobile OTP codes
    (delete / clear all).
  - **Media** — stored blobs with delete (single/all).
  - **Client setup** — public keys and URLs, APK patcher and WA Web connector.
  - **Live traffic** — decoded stanza stream: filter by direction, type, number or
    stanza ID, open a stanza to read all of it, pause/clear.
  - **Console** — live server log output (level filter, search, pause, clear).
  - **Tools** — send a test message, set the webhook URL, delete all data of one kind.
  Destructive actions go through an in-app confirmation modal.
- Admin HTTP API (Basic auth) for accounts, devices, groups, media, prekeys,
  newsletters, queues, app-state, webhooks and resets.
- Host metrics via OTP `:os_mon` (`cpu_sup`/`memsup`) and a logger handler
  (`WA.Core.LogRing`) that keeps recent log lines for the dashboard console.
- Lock-free hot-path telemetry (`:counters` + `:atomics`), ETS-cached store
  with periodic DETS persistence, single-writer codec pool of Nim processes.
- Docker multi-stage image with a Pinggy TCP tunnel sidecar (ngrok optional).

---

## Tech stack

| Layer | Technology |
|---|---|
| Language / runtime | **Elixir 1.20** on **Erlang/OTP 28+** |
| Web framework | **Phoenix 1.8** (Bandit adapter, LiveView 1.2) |
| JSON | Elixir built-in **`JSON`** module (no external JSON dependency) |
| Protocol codec | **Nim 2.4** standalone framed codec (`codec_src/wa_codec.nim`) handling WABinary + protobuf schemas + XEdDSA |
| Cryptography | Curve25519 / XEdDSA / AES-GCM / SHA-256 / HKDF; libsodium + OpenSSL in the Nim codec, `:crypto` in Elixir |
| Wire protocol | WhatsApp Noise (XX / IK / XXfallback), WABinary, protobuf payloads, MEX GraphQL-over-IQ, usync, app-state sync |
| Storage | **DETS** tables (durable) + **ETS** caches/indexes; periodic sync, lock-free cached writes with dirty tracking |
| Concurrency | OTP GenServers, DynamicSupervisor for sessions, partitioned Registry, Task.Supervisor, `:persistent_term`; `:os_mon` (`cpu_sup`/`memsup`) for host CPU/RAM metrics |
| Assets | Tailwind CSS 4 + esbuild + Heroicons/DaisyUI (built during the Docker image build) |
| Packaging | Docker multi-stage build (Nim codec → Elixir release → slim runtime), Docker Compose |
| Tunnelling | Pinggy raw TCP over SSH (default, free, no account) or ngrok (optional profile) |
| Testing | ExUnit + external client harnesses (mobile OTP/DM, companion linking, feature coverage, media, offline queue, receipts) |

---

## Architecture

```
                Android / iOS primaries        WhatsApp Web companions
                (raw Noise TCP)                (WSS /ws/chat)
                        │                               │
                        └──────────┬────────────────────┘
                                   ▼
                    ┌───────────────────────────────┐
   public tunnel ──▶│  WA.Transport.MuxListener     │  one raw TCP port (7000)
   (Pinggy/ngrok)   │  peek 4 bytes:                │
                    │   0x16        → HTTPS (4443)  │
                    │   WA<ver>\x03 → Noise  (5222) │
                    │   else        → HTTP   (4000) │
                    └───────────────────────────────┘
                                   │
              ┌────────────────────┼─────────────────────┐
              ▼                    ▼                     ▼
      WA.Transport.WS      WA.Transport.TCP        Phoenix HTTP API
      (WebSock)            Connection              (/v2, /api, /mms, /pps)
              └────────────┬───────┘
                           ▼
                    WA.Session (GenServer, per connection)
                    ├── Login / Dispatch / LinkCode / Provisioning
                    ├── IQ namespaces (WA.Session.IQ.*)
                    ├── MEX dispatcher (WA.Session.MEX.*)
                    ├── Routing / Delivery / Group routing
                    └── Privacy / Presence / Social / Business / Extras
                           │
        ┌──────────────────┼────────────────────┐
        ▼                  ▼                    ▼
  WA.Codec pool      WA.Core.*             WA.Features.*
  (Nim processes)    Store (DETS+ETS)      Groups, Newsletters, Media,
  JSON ↔ Nim         Accounts, Devices,    Pairing, MobileRegistration,
                     Crypto, Ids, JID,     Webhook, Stats
                     Telemetry, SysInfo,
                     LogRing
```

- **Single port, three protocols** — the mux opens a local connection to the
  real listener and relays bytes after the 4-byte prefix. That makes one
  tunnel/port enough for HTTPS media, the WebSocket companion transport and
  the raw mobile Noise transport.
- **Codec offload** — all WABinary and protobuf schema work happens in a pool
  of supervised Nim processes (`WA.Codec`), called with JSON over a framed
  stdio port. Elixir passes JSON as iodata to avoid flattening copies.
- **Store** — durable state lives in DETS (`devices`, `signal`, `queues`,
  `config`, `accounts`, `groups`, `media`, `newsletters`). Hot tables are
  mirrored in ETS; writes go directly to ETS and a dirty set is flushed to
  DETS every 5 seconds (and on shutdown). Reads never touch the GenServer.
- **Sessions** — one `WA.Session` per connection, tracked in a partitioned
  `Registry` by phone JID and LID JID. Connection handshake is Noise
  (XX/IK/XXfallback), then every stanza is a decoded WABinary node.
- **Tunnel** — `WA.Transport.Tunnel` polls the ngrok API and/or a tunnel
  endpoint file and publishes the public `host:port` to `:tunnel_host` /
  `:media_host`; `/api/noise` and `media_conn` hand it to clients.

---

## Quick start (Docker)

Clone the repository and enter it (no local Elixir/Nim/Android SDK needed — Docker builds everything):

```sh
git clone https://github.com/<your-org>/privwa.git
cd privwa
```

### 1. Configure

```sh
cp .env.example .env
# Set a strong WA_API_PASSWORD (>= 12 chars) and a random SECRET_KEY_BASE in .env.
# Example generator for SECRET_KEY_BASE:
python3 -c 'import secrets; print("SECRET_KEY_BASE=" + secrets.token_urlsafe(48))'
```

`.env` minimum required settings:

- `WA_API_PASSWORD` — strong dashboard/API password (>= 12 chars; production refuses `"testing"`).
- `SECRET_KEY_BASE` — random secret that signs dashboard logins (>= 64 chars; the server refuses to start without your own value).

### 2. Build and start

```sh
docker compose up -d --build
docker compose logs -f wa_server tunnel
```

What you get:

- `wa_server` — the Elixir release on internal ports (mux `7000`, HTTP `4000`,
  HTTPS `4443`, mobile Noise `5222`), data in `./priv/data`, certs in
  `./priv/certs`.
- `tunnel` — Pinggy raw TCP sidecar sharing the server network namespace; it
  forwards `127.0.0.1:7000` to a public `host:port` and writes that endpoint
  into the shared volume for `WA.Transport.Tunnel` to discover.

The compose file publishes the Docker mux on host loopback
(`127.0.0.1:17000` by default; set `WA_HOST_BIND=0.0.0.0` in `.env` to expose on LAN,
and `WA_HOST_MUX_PORT` to change port). Public mobile clients reach it through the
tunnel sidecar. Once the tunnel endpoint is published, `GET /api/noise` returns it:

```sh
docker compose logs tunnel | grep 'endpoint:'
curl -s --noproxy '*' "http://127.0.0.1:17000/api/noise" | python3 -m json.tool
# Or directly through the public tunnel host:port printed by the tunnel log.
```

### 3. Dashboard

Open `http://localhost:17000/` (host loopback mux) or `http://<PUBLIC_HOST:PORT>/` (the tunnel endpoint from `docker compose logs tunnel`) and sign in with `WA_API_PASSWORD`. A sign-in lasts a week, and ends early if you change the password.

The dashboard is split into sidebar sections — `?tab=overview`, `accounts`,
`groups`, `pairings`, `media`, `traffic`, `console`, `system`, `apk`, `tools`:

- **Overview** shows the public endpoint to copy into clients, what needs
  attention, live traffic and who is online.
- **System** shows server resources (CPU/load, RAM, uptime, BEAM processes).
- **Accounts / Groups / Media / Pairing & OTP** allow searching and deleting
  accounts, companion devices, groups, pending OTP codes and media blobs
  (with a confirmation modal).
- **Console** streams the server's log output live (filter by level, search,
  pause, clear).
- **Client setup** has the server keys and URLs. It also takes stock WhatsApp
  APKs, patches them for this server's public endpoint inside Docker, and
  returns the patched APK(s) for download.

### 4. Patch WhatsApp APKs from the Web UI (Docker)

PrivWa and its Docker image contain **only the APK patcher and compiled patch payloads** — no WhatsApp APK or WhatsApp client code is bundled. You supply your own stock WhatsApp APKs at patch time:

1. Extract your stock WhatsApp bundle (APKM / splits) on your computer so you have `base.apk` and the split APKs (`split_config.arm64_v8a.apk`, `split_i18n_en.apk`, etc.). **Do not use an already-modified build** — start from stock.
2. Open the dashboard → **Client setup** (`/?tab=apk`).
3. Select `base.apk` **and** the split APKs (or just `base.apk` if you only need the patched base), click **Upload & patch APK**.
4. The status page refreshes automatically while `apktool` rebuilds and signs everything with the server's PrivWa keystore. When done click **Download patched APK** (single `base`) or **Download all APKs (.zip)** (all signed splits + install notes).

The patcher applies:
- PrivWa Noise root public key (`classes2.dex`) and registration X25519 public key (`classes12.dex`) matching this server (`/api/noise`).
- Pin-free `networkSecurityConfig` and Java `CertificateVerifier` pin-method bypass.
- Media TLS trust via `X.X6G` patched to also trust system CAs (so TLS uploads to the PrivWa ECDSA cert pass).
- In-process native socket redirect (`assets/privwa/libprivwa_redirect.so` compiled payload) + PrivWa draggable overlay bubble (`classes17.dex` compiled payload) preconfigured to this server's public tunnel host:port.
- Self-contained native TLS and registration-key bootstrap: on first launch the app patches its own decompressed native libs inside its app sandbox (as the app UID — no root, Frida, iptables/DNAT, or proxies) and restarts itself once.

**Install on an Android device** (fresh install recommended when switching servers/keys — uninstalling logs the old account out). The WebUI zip is self-contained — just install all APKs from it in one session:

```sh
# Unzip downloaded bundle (gives signed_base.apk, signed_arm64.apk, splits...)
unzip -o privwa_patched_apks.zip -d patched_out

# Plain install of the WebUI-produced APKs (no root helper needed):
adb uninstall com.whatsapp   # if switching from another build/signature
adb install-multiple --no-incremental patched_out/*.apk
```

Then launch WhatsApp. On first launch the PrivWa bubble overlay appears, the app patches its decompressed native libs and restarts itself once; afterwards it targets the server's public tunnel endpoint automatically. Enter your phone number and approve with the OTP shown on the dashboard's **Pairing & OTP** tab (also `GET /api/mobile/registrations` with Basic auth). Set a non-empty profile name on the phone (this lets WhatsApp include a `setting_pushName` critical patch when linking companions).

**Target WhatsApp version and first-run notes:**
- The native patches and smali hooks in `patch_apk.py` are verified on **WhatsApp Android 2.27.2.2** (`base.apk` + `split_config.arm64_v8a.apk`). Other versions can have different smali shapes (`X/005.smali`, `X.X6G`) or `libwhatsappmerged.so` offsets — fixed-offset native patches refuse to run if the expected layout signature is not found, but DEX patches still expect 2.27.2.2 structure.
- On a brand-new install WhatsApp 2.27's own background DB worker can abort once right after `/v2/register` (`Unable to open writable db`). Reopen WhatsApp — it resumes on the permissions/profile screens and finishes registration to the Chats UI. (Server-side account registration itself has already completed.)
- Default Pinggy **free** tunnels expire after **60 minutes** and get a new `host:port` on reconnect. If the tunnel endpoint changes, tap the pink **PrivWa** overlay bubble and save the new `host:port` (current value is in the dashboard / `docker compose logs tunnel`, and `/api/noise` `public_host`).

**API-only APK patch usage** (authenticated HTTP; field name is `files[]`, not `files`):

```sh
curl -u "admin:$WA_API_PASSWORD" -X POST \
  -F "files[]=@base.apk" \
  -F "files[]=@split_config.arm64_v8a.apk" \
  "http://127.0.0.1:17000/api/apk/patch"
# -> {"job_id":"...","status_url":"/api/apk/jobs/...","download_url":"/api/apk/jobs/.../download",...}
# Or via the WAN tunnel URL directly (mux accepts plain HTTP or HTTPS on the tunnel port):
#   "http://<PUBLIC_HOST:PORT>/api/apk/patch"
curl -u "admin:$WA_API_PASSWORD" "http://127.0.0.1:17000/api/apk/jobs/<JOB_ID>"
curl -u "admin:$WA_API_PASSWORD" -OJ "http://127.0.0.1:17000/api/apk/jobs/<JOB_ID>/download"
```

### 5. WA Web connector shim (`connect_private_server.js`)

The repository ships the WA Web → PrivWa browser connector in **`web_shim/connect_private_server.js`**, also bundled inside the container/release OTP `priv` dir and served by the server at **`GET /connect_private_server.js`**.

Download it directly from your running Docker server:

```sh
curl --noproxy '*' -o connect_private_server.js "http://<PUBLIC_HOST:PORT>/connect_private_server.js"
```

Use it to link a browser WA Web session to your Android primary via **pairing code**:

1. Ensure your Android primary is logged in and connected to PrivWa (check **Overview** / `connected_jids`).
2. Open `https://web.whatsapp.com` in Chrome and open **DevTools Console** (Chrome may ask you to type `allow pasting` the first time).
3. Default local port: when downloaded from the server's `GET /connect_private_server.js` (or the dashboard link), the server injects `privServer` automatically from Docker's published mux config (`WA_HOST_MUX_PORT` / `WA_HOST_BIND`, default `http://127.0.0.1:17000`; outside Docker it uses the configured `http_port`). So local pasting works with **no `__waPrivConfig` override**. On a remote server from a different computer, override explicitly:

   ```js
   window.__waPrivConfig = { tunnel: 'http://<PUBLIC_HOST:PORT>', privServer: 'http://<PUBLIC_HOST:PORT>' };
   ```

4. Paste the full contents of `connect_private_server.js` into the console and press Enter. Chrome prompts to allow a small helper popup (`/__waweb_shim`) — allow popups; that popup relays the chat WebSocket through PrivWa and trusts PrivWa's Noise CA root. **Note:** a full page reload wipes pasted JS — re-paste promptly on reload (keep the tab open when possible) so WA Web does not briefly reach real Meta with PrivWa keys and clear its session.
5. On WA Web click **Link with phone number instead** / **Log in with phone number**, enter the phone number in full international format (e.g. `358401234567` so the country code parses cleanly).
6. Two approval modes:
   - **Real primary phone online**: WA Web shows an 8-character code — on your Android phone open **Linked devices → Link a device → Link with phone number instead** and enter it promptly.
   - **Simulated account (no primary phone on server)**: WA Web shows an 8-character code (`XXXX-XXXX`). Open the Web UI **Pairing & OTP** tab, type that code into the pending pairing's input and click **Approve**. The server runs the simulated-phone link crypto and the companion logs in; the shim then auto-completes simulated critical bootstrap (which has no phone `SettingPushName` patches) so WA Web opens into the Chats UI instead of stalling on `Loading your chats`. Accounts with a primary phone (device 0) never use simulated approval or simulated bootstrap.
7. With a real primary online, initial critical app-state sync, media TLS uploads and history-sync blob downloads complete over PrivWa. Keep the WA Web tab and helper popup open.

The shim intercepts `*.whatsapp.net/mms/...` media downloads through the helper popup so history-sync blobs and media come from PrivWa rather than Meta production. Remove/undo on a session with `window.__waPrivShim.restore()`.

### Optional: ngrok instead of Pinggy

```sh
docker compose --profile ngrok up -d
```

Set `NGROK_AUTHTOKEN` in `.env`. Note that ngrok TCP endpoints require a
verified card on the ngrok account (free accounts get `ERR_NGROK_8013`).

### Docker image details

The `Dockerfile` is a three-stage build:

1. `codec` (Debian bookworm) — downloads Nim 2.4.4, builds `wa_codec.nim`
   against `nim_codec/{protocol,crypto,store}` with libsodium/OpenSSL/zlib.
2. `build` (Elixir 1.20.5 / OTP 29.2.1) — fetches prod deps, compiles the app and
   builds the OTP release `privwa`.
3. `runtime` (Debian bookworm-slim) — runtime with `tini`, the release, `priv/certs`,
   the Nim codec binary, plus Python 3, headless Java JRE, official `apktool` 3.0.3 jar,
   `zipalign` and `apksigner` for the built-in APK patcher. Only the patcher script
   (`apk_patcher/patch_apk.py`), prebuilt compiled patch payloads (`apk_patcher/prebuilt/`)
   and the WA Web shim (`web_shim/`) are copied in — **no WhatsApp APKs or WA client code**.

The build context is the repository root. `.dockerignore` (or
`Dockerfile.dockerignore` in the development workspace) keeps `_build`, `deps`,
local data, secrets and docs out of the context.

---

## Configuration

All runtime settings are environment variables (see `.env.example`).

### Core server

| Variable | Default | Description |
|---|---|---|
| `WA_API_PASSWORD` | `testing` (dev only) | Dashboard sign-in and API Basic-auth password. **Required in prod/Docker; must be >= 12 chars and not `testing`.** |
| `WA_DATA_DIR` | `priv/data` | DETS storage directory |
| `WA_CERTS_DIR` | `priv/certs` | TLS certificate directory |
| `WA_TLS_CERT` / `WA_TLS_KEY` | `localhost.crt` / `localhost.key` | Override TLS cert/key paths |
| `WA_BIND_IP` | `127.0.0.1` (dev) / `0.0.0.0` (Docker) | Bind address for HTTP, HTTPS, mobile TCP and mux |
| `WA_HTTP_PORT` | `4000` | Plain HTTP listener |
| `WA_HTTPS_PORT` | `4443` | HTTPS/WSS listener |
| `WA_MUX_PORT` | unset (disabled) | Single-port mux (TLS + HTTP + Noise); `7000` in Docker |
| `WA_PUBLIC_SCHEME` | `https` | Scheme used in client-facing URLs |
| `WA_PUBLIC_HOST` | tunnel host | Fixed public `host:port` when no tunnel discovery is active |
| `WA_MEDIA_HOST` | tunnel/auto | Host advertised in `media_conn` and media URLs |
| `WA_MEDIA_HOST_FORCE` | `false` | Always advertise `WA_MEDIA_HOST` instead of guessing a LAN interface |
| `WA_CODEC_WORKERS` | `6` | Number of Nim codec worker processes |
| `WA_TRAFFIC_LOG` | unset | Path to append decoded stanzas as JSONL (for debugging) |
| `WA_WEBHOOK_URL` | unset | Default outbound webhook URL for message stanzas |
| `WA_REGISTRATION_BASE_URL` | auto | Override base URL returned in `/api/noise` |
| `WA_REGISTRATION_SCHEME` | `http` | Scheme for the registration base URL |
| `WA_MOBILE_FALLBACK_PHONE` | unset | Phone used by mobile registration fallback (dev/harness) |
| `WA_IOS_FALLBACK_PHONE` | fallback phone | iOS registration fallback phone |
| `WA_IOS_EXIST_STATUS` | unset | Fallback status returned by iOS `/v2/exist` |
| `WA_IOS_ABPROP_EXPCFG` | unset | iOS AB-prop experiment config fallback |

### Tunnel & Docker

| Variable | Default | Description |
|---|---|---|
| `WA_TUNNEL_FILE` | `/run/wa_tunnel/endpoint` (Docker) | File where the sidecar writes `host:port` |
| `WA_TUNNEL_TARGET` | `127.0.0.1:7000` | Local target the tunnel forwards to |
| `WA_TUNNEL_SERVER` | `a.pinggy.io` | Pinggy SSH server |
| `WA_TUNNEL_SSH_PORT` | `443` | Pinggy SSH port |
| `WA_TUNNEL_USER` | `tcp` | Pinggy SSH user |
| `WA_NGROK_API` | `http://127.0.0.1:4040` (Docker) | Comma-separated ngrok local API URLs to poll |
| `WA_NGROK_POLL_MS` | `5000` | Tunnel polling interval |
| `NGROK_AUTHTOKEN` / `NGROK_REGION` | — | ngrok profile credentials/region |
| `WA_DATA_DIR_HOST` | `./priv/data` | Host directory mounted as `/app/data` |
| `WA_HOST_BIND` / `WA_HOST_MUX_PORT` | `127.0.0.1` / `17000` | Loopback publish of the container mux |
| `SECRET_KEY_BASE` | — | Signs dashboard logins. **Required in prod/Docker; must be your own random value of >= 64 chars.** |
| `PHX_HOST` | `localhost` | Phoenix URL host |

---

## Public API & endpoints

### Unauthenticated

| Method & path | Purpose |
|---|---|
| `GET /api/noise` | Noise CA root key, cert chain, `public_host`, `mobile_tcp_host/port`, `registration_base_url`, fallback flag |
| `POST /v2/exist`, `/v2/code`, `/v2/register`, `/v2/challenge`, `/v2/security`, `/v2/consent` | Mobile OTP registration endpoints |
| `GET /v2/exist`, `GET /v2/reg_onboard_abprop`, `POST /v2/reg_onboard_abprop`, `/v2/pre_pn_client_log`, `/v2/client_log` | iOS registration helpers |
| `GET /status.php`, `POST /falco/pigeon_nest`, `POST /falco/pigeon_health_metrics`, `POST /wa_fls_upload_check`, `GET /wa/static/network_resource`, `GET /wa/static/downloadable`, `POST /prewarm`, `POST /graphql` | Client bootstrap endpoints (`/falco/*` bodies are binary thrift, not parsed) |
| `GET /__waweb_shim` | WhatsApp Web shim bootstrap |
| `GET /ws/chat` | Raw WhatsApp protocol WebSocket |
| `POST/GET/DELETE /mms/*path`, `POST /pps/*path` | Media upload/download/delete and business cover photos |
| `GET /connect_private_server.js` | Download WA Web connector shim (`web_shim/connect_private_server.js`) |
| `GET /__waweb_shim` | Helper popup HTML page used by the WA Web connector |


### Authenticated (HTTP Basic auth: `admin` / `WA_API_PASSWORD`)

The dashboard itself (`GET /`) uses the sign-in page instead of Basic auth.

| Method & path | Purpose |
|---|---|
| `GET /api/stats` | Metrics summary + connected JIDs + Noise keys |
| `GET /api/traffic/recent` | Recent decoded stanzas (ring buffer) |
| `GET /api/pairings`, `GET /api/pairing/codes`, `POST /api/pairings/:ref/approve` | Companion pairing inspection/approval |
| `POST /api/inject` | Inject a stanza to a JID (deliver or queue) |
| `GET/POST /api/webhook` | Read/set outbound webhook URL |
| `GET /api/accounts`, `GET /api/devices`, `GET /api/mobile/registrations` | Accounts/devices inspection |
| `POST /api/devices/:jid/remove`, `POST /api/accounts/:phone/remove`, `POST /api/sessions/:jid/kick` | Remove devices/accounts, kick live sessions |
| `GET /api/newsletters`, `GET /api/groups`, `GET /api/groups/:jid`, `POST /api/groups/:jid/remove` | Channels/groups inspection |
| `GET /api/queues/:jid`, `POST /api/queues/:jid/clear` | Offline queue inspection/clear |
| `GET /api/media`, `GET /api/prekeys/:jid`, `DELETE /api/prekeys/:jid`, `POST /api/prekeys/:jid/request_upload` | Media/prekey inspection |
| `GET/POST /api/business/catalog/:jid` | Seed/inspect a business catalog |
| `GET /api/appstate/:jid`, `POST /api/appstate/:jid/{clear,notify,trim,put}` | App-state inspection/manipulation |
| `POST /api/reset` | Reset telemetry/traffic state |
| `POST /api/apk/patch` | Multipart upload of stock `base.apk` (+ splits) → starts patch job, returns `job_id` |
| `GET /api/apk/jobs/:id` | Patch job status JSON + log tail |
| `GET /api/apk/jobs/:id/download` | Download patched APK bundle zip (`?type=base` for single base APK) |
| `GET /api/apk/jobs/:id/page` | Auto-refreshing HTML status + download page (used by web UI form) |


---

## Local development

Requirements: Elixir 1.20 / OTP 28+, Nim 2.4.4 (or use the Docker build),
Node not required (assets are prebuilt).

```sh
mix setup                    # deps + assets
mix phx.server               # HTTP :4000, HTTPS :4443, mobile Noise :5222
mix test                     # unit/controller tests
```

Dashboard: <http://localhost:4000> (password `WA_API_PASSWORD`,
default `testing`). Dev logging is at `:info` (no per-request `[debug]`
params dumps); the same log lines are streamed to the dashboard **Console**
tab, and `/falco/*` analytics bodies are skipped by the JSON body parser.

To run locally exactly like the container (single mux port + Pinggy tunnel),
set `WA_MUX_PORT` (use e.g. `17000` on macOS where AirPlay occupies `7000`),
`WA_PUBLIC_SCHEME=https`, `WA_TUNNEL_FILE`, then run
`docker/tunnel-entrypoint.sh` as a sidecar with
`WA_TUNNEL_TARGET=127.0.0.1:<mux port>`.

To rebuild the Nim codec binary locally (codec Nim modules live in
`nim_codec/` in the release repository and in `../nim_client/src/` in the
development workspace):

```sh
nim c -d:release --mm:arc \
  --path:nim_codec/protocol --path:nim_codec/crypto \
  --passL:"-lsodium -lcrypto -lz" \
  -o:priv/bin/nim_codec codec_src/wa_codec.nim
```

---

## Protocol & feature coverage

Measured against the WhatsApp Web protocol surface (schema 4.5.0, WA Web
2.3000.1060855192) and client implementations:

| Surface | Coverage |
|---|---|
| IQ namespaces | 33 / 33 recognized (143 IQ stanzas routed) |
| MEX operations | 243 / 243 IDs known — 112 backed by real server state, 131 return typed empty skeletons |
| Notifications | 18 / 29 emitted (incl. `mex`, `privacy_token`, `disappearing_mode`, `companion_reg_refresh`, `ib` dirty bits, `account_sync`, `devices`, `server_sync`, `link_code_companion_reg`) |
| App-state | 5 / 5 collections, all 69 actions pass through store-and-forward with versioning |
| USync | contact, status, text_status, picture, business, devices, lid, username, disappearing_mode |
| Messaging | 1:1, group (SKDM), status broadcast, channel fan-out, receipts, chatstate, presence, retry receipts, acks, offline queue |
| Groups/communities | full `w:g2` surface + group/community MEX operations |
| Channels & business | newsletter admin/pinning/insights surface, catalog/profile/orders/categories MEX |
| Events | sharable events CRUD, RSVP, invitations, join/invite links |

Intentionally out of scope: calls (offer/terminate stubs only), QR pairing,
passkeys, AI/bot agents, WAM/Waffle account-linking/ACS, org-admin GraphQL,
coexistence, CRM/customer-manager, WhatsApp Ads/CTWA, payments/ACS, support
forms, quick promotions, OIDC, native ML models, and a few business/pay
notifications. See `docs/FEATURE_GAPS.md` for the detailed per-area report.

---

## Security model

- **Device key binding** — every device's Noise static key is bound on first
  login; a later login with a different Noise key is rejected (`401`). Legacy
  devices without a bound key are held in a pending-identity state until they
  upload a fresh prekey bundle whose identity matches and whose signed prekey
  carries a valid XEdDSA signature.
- **Number ownership** — a primary registration for a number that already has
  a different primary identity/Noise key is refused (`number_in_use`).
  Re-registering with the same keys is allowed; a fresh registration removes
  old companions, their prekeys/queues and kicks their sessions.
- **Pairing authorization** — companion link-code requests for an account
  with a primary device require that primary to be online; the simulated
  flow only works for accounts without a primary. Only a logged-in device 0
  of the pairing's account can drive the primary side (`primary_hello`,
  `pair-device`). Companion removal is restricted to the owning device 0 (or
  the companion itself).
- **Prekey validation** — uploaded signed prekeys are verified with XEdDSA
  before storage; pending-identity uploads must carry the expected identity.
- **OTP hardening** — code reuse window, per-code attempt limit, per-window
  failure limit and per-phone registration lock.
- **Panel protection** — the dashboard has a password sign-in and the API requires HTTP Basic auth; production
  refuses to boot with a missing/weak/`testing` `WA_API_PASSWORD`.
- **Payload privacy** — E2EE message content is relayed opaquely; the server
  never decrypts message payloads.

---

## Project layout

```
.
├── Dockerfile                 # multi-stage build (Nim codec → Elixir release → runtime)
├── Dockerfile.dockerignore    # build-context filter for the Docker build
├── docker-compose.yml         # wa_server + tunnel (Pinggy) [+ ngrok profile]
├── docker/tunnel-entrypoint.sh# Pinggy SSH loop, publishes host:port to WA_TUNNEL_FILE
├── apk_patcher/               # patch_apk.py + prebuilt/ compiled patch payloads (no WA APKs)
├── web_shim/                  # connect_private_server.js for WA Web → PrivWa browser linking
├── .env.example               # configuration template
├── mix.exs / mix.lock         # Elixir project (app :privwa)
├── config/                    # config.exs, dev/prod/test, runtime.exs
├── lib/
│   ├── privwa.ex, privwa/application.ex
│   ├── privwa_web/            # endpoint, router, dashboard LiveView, API/media/registration controllers
│   └── wa/                    # protocol server (path == module)
│       ├── core/              # WA.Core.*: Store, Accounts, Devices, Crypto, Ids, JID, Telemetry, SysInfo, LogRing
│       ├── codec.ex, codec/   # Nim codec pool (JSON stdlib, iodata framing)
│       ├── noise.ex, noise/   # Noise XX / IK / XXfallback
│       ├── transport/         # WA.Transport.*: TcpListener, MuxListener, Tunnel, WS
│       ├── features/          # WA.Features.*: Groups, Newsletters, Media, Pairing,
│       │                      #   MobileRegistration, Webhook, Stats
│       └── session.ex, session/
│           ├── login.ex, dispatch.ex, link_code.ex, provisioning.ex, presence.ex
│           ├── iq.ex + iq/    # WA.Session.IQ.*: AppStateSync, Business, Extras, Misc,
│           │                  #   Newsletter, Prekeys, Social, USync
│           ├── mex.ex + mex/  # WA.Session.MEX.*: Event, Fallback, Group, Privacy
│           ├── group/         # WA.Session.Group.*: IQ, Links, Members
│           ├── routing.ex + routing/  # WA.Session.Routing.*: Delivery, Group
│           └── privacy.ex, helpers.ex
├── codec_src/wa_codec.nim     # standalone framed codec (WABinary + protobuf + XEdDSA)
├── nim_codec/                 # Nim modules imported by the codec (protocol, crypto, store)
├── priv/
│   ├── certs/                 # TLS cert/key (replace for production)
│   ├── web_shim/              # bundled WA Web connector (served at /connect_private_server.js)
│   ├── static/                # icons, plus built CSS/JS in assets/ (gitignored)
│   └── data/                  # DETS tables at runtime (gitignored)
├── assets/                    # Tailwind/esbuild sources
├── test/                      # ExUnit tests
└── docs/FEATURE_GAPS.md       # detailed protocol/feature coverage report
```

---

## Testing

- `mix test` — unit/controller tests (includes LiveView tests for the
  dashboard tabs, search/delete flows and the live log console). To run tests
  entirely inside Docker without Elixir on the host, build the `build` stage and
  run `MIX_ENV=test`:

  ```sh
  docker build --target build -t privwa-test:local .
  docker run --rm -e MIX_ENV=test -e PHX_SERVER=false privwa-test:local sh -c "mix local.hex --force && mix local.rebar --force && mix deps.get && mix test"
  ```
- End-to-end client harnesses (maintained alongside the project) exercise:
  mobile OTP registration + DM, companion linking, feature coverage (digest,
  privacy, status, push, QR, business, catalog, newsletter), offline queue,
  streaming media upload/download, group permissions/presence and
  receipts/chatstate.
- Security checks cover number ownership, companion authorization, legacy
  pending-identity verification, prekey signature validation, login spoofing
  rejection and companion removal authorization.

---

## Credits

**PrivWA / PrivWa** — created by **ShellTear**.

Built with Elixir, Phoenix, Nim, and the open-source WhatsApp protocol
community's documentation and schemas.
