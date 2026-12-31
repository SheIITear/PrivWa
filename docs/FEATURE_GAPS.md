# PrivWa feature gap report

Current as of **2026-12-30** (after the second implementation pass). Sources compared
against the server (`wa_server/lib`):

- **whatspec** (`whatspec/generated`, WA Web `2.3000.1060855192`, schema 4.5.0):
  143 IQ stanzas / 33 namespaces, 29 notification types, 243 MEX operations,
  5 app-state collections / 69 actions, 205 outgoing stanzas, 25 incoming parsers,
  30 server-request pushes, ~1.7k AB props.
- **Baileys 7.2.4** (`wasource/Baileys/packages/baileys`): `Socket/*.ts`,
  `Types/Events.ts`, `Types/Mex.ts`.

Calls and QR pairing are intentionally excluded from scope (see
[Out of scope](#intentionally-out-of-scope)).

## Scorecard

| Surface | whatspec total | PrivWa state |
|---|---|---|
| IQ namespaces | 33 | **33 / 33** namespaces recognized and dispatched; low-value/ad-only stanzas return empty results |
| MEX operations | 243 | **243 / 243** whatspec operation IDs known: **112 backed by server state**, **131** return typed empty skeletons (plus mobile `GetDynamicRegistrationUpsells` ID `28809288025418238` → 132 skeletons total) |
| Notifications | 29 types | **18 emitted** (incl. `mex`, `privacy_token`, `disappearing_mode`, `companion_reg_refresh`, `registration`, `ib` dirty bits); **11 not emitted** |
| Server-request pushes (`srvreq`) | 30 | Group dirty bits, membership retry, companion refresh and biz/coexistence subset covered; rest are ads/PSA/passkey/Waffle/pay |
| App-state | 5 collections / 69 actions | All 5 collections and all actions pass through versioned store-and-forward (`SyncdSnapshot`/`SyncdPatch`) |
| Stanza types | message/receipt/chatstate/presence/status/ack/notification/ib | All routed; group/community `ib` dirty bits emitted |
| Baileys `QueryIds` | 23 MEX ids | All 8 previously unknown Baileys IDs implemented; remaining Baileys notes in [Baileys notes](#baileys-specific-notes) |

## Implemented and backed by server state

### Number ownership & device auth
- A primary registration for a number that already has a different primary
  identity/Noise key is refused (`number_in_use`); same-key re-registration is
  allowed and keeps companions.
- Lazy device-0 login only creates an account for a number with no account at all
  (never for companion-only or existing accounts).
- Legacy devices without `noise_pub` must prove key possession: the session is
  held until a fresh prekey upload carries a valid **XEdDSA-signed prekey** for
  that identity (Nim codec command `0x06` verify); otherwise the unverified
  account is refused. Brand-new first-login devices are provisional and bind once.
- Prekey uploads validate the signed-prekey signature (`0x05 || skey_pub`) before
  storing anything.
- Companion pairing validates the phone JID; an account with a primary device 0
  requires that primary to be online (primary-driven pairing). Simulated pairing
  only works for accounts without a primary device.
- `remove_account` kicks live sessions; fresh primary registration drops
  companions, their prekeys/queues, kicks their sessions and notifies removal.
- Offline delivery never queues for nonexistent target devices/accounts.

### Messaging, keys, media and routing
- **Groups & communities (`w:g2`)**: all 33 whatspec `w:g2` requests handled
  (create/leave/add/remove/promote/demote/admin, subject/description/settings,
  invite/accept/join approval, linked groups/sub-groups/suggestions, reports/revoke/ack).
  Group notifications also push `<ib><dirty type="groups|communities"/>` to online recipients.
- **Privacy**: settings, disallowed lists, orgs list, privacy tokens, status privacy,
  disappearing mode, blocklist, optoutlist, PSA chat block, spam reports, TOS, backup crypto.
- **Keys/encrypt**: digest, identity, key_fetch, prekey upload, rotate, add/delete/set ops.
- **USync**: contact, status/text_status, picture, devices, lid, username,
  disappearing_mode. (`features` and `bot_profile` protocols not answered; `business` is a stub.)
- **App-state sync**: opaque store-and-forward of SyncdSnapshot/SyncdPatch with
  versioning, `server_sync` push to own devices and dirty-bit IQs.
- **Messaging**: E2EE payloads relayed opaquely (text, media, polls, reactions, edits,
  revokes, view-once, buttons/lists/templates, interactive, albums, products/orders,
  live location, pin/keep, etc.). Routing covers 1:1 fan-out/DSM, group sender keys/SKDM,
  status broadcast, newsletter fan-out, offline queue, receipts/chatstate/presence and retry receipts.
- **Media**: `media_conn`, chunked streaming upload, download, delete, profile/group pictures.
- **Pairing**: link-code pairing (simulated and primary-driven), companion add/remove,
  `devices` notifications, history-sync relay, mobile OTP registration.

### MEX with real state (`WA.Session.GroupMEX`, `EventMEX`, newsletter MEX, etc.)
- **Newsletter core**: create/follow/unfollow/mute/update (name, description and
  `picture` upload or removal via `""`)/delete/fetch/list/directory/recommended/similar,
  followers/subscribers/admin info.
  All Baileys 7.2.4 IDs implemented (`8823471724422422` create, `9783111038412085`
  subscribers,   `29766401636284406` mute, `9864994326891137` unmute, `7130823597031706` admin count, `7341777602580933`
  change owner, `6551828931592903` demote, `24503548349331633` message capping).
- **Newsletter admin**: admin invites create/accept/revoke, pending invites, admin
  profiles, insights, pin/unpin messages, reaction sender list, question response state
  update, admin profile setting, enforcements, reports, admin capabilities, star counters,
  paid-partnership/AI-content labels, domain previewability, exposures, change owner/demote.
  (`poll voters` returns a shaped list, not aggregated vote storage.)
- **Groups / communities MEX**: `FetchGroupInfo` (+ IncludBots/Acp2 variants),
  `FetchGroupInviteCode`, `FetchGroupInviteInfo`, `FetchLinkedGroupInfo`,
  `FetchMembershipApprovalRequests`, `FetchSubgroupSuggestions`, `FetchAllSubgroups`,
  `QuerySubgroupParticipantCount`, `FetchGroupIsInternal`, `UpdateGroupProperty`,
  `GroupCreate`, `GroupJoin`, `GroupMembershipRequestRetry`, email/SMS invite queries,
  group encryption key notification shape, meta config fetch, transfer ownership.
- **Sharable events MEX** (`WA.Session.EventMEX`): create/get/update/delete/list,
  RSVP, add/remove invitations, join via link, leave, invite link get/create/rotate/
  invalidate, link preview, reconcile, place search, preset covers and guest-joined
  notification — backed by stored event records.
- **Business MEX**: `BizCreateOrder` (stored), categories V1/V2, price tiers, profile
  shimlinks, cart refresh, catalog-has-categories, report product, `EditBizProfile`,
  address autocomplete, linked Facebook page / eligible pages, merchant compliance,
  order query, business profile basic.
- **Username / text status / privacy MEX**: username get/set/availability/PIN, text status
  list/update, privacy settings/lists.
- **Notifications / privacy pushes**: `notification type="mex"` on username set/delete,
  `privacy_token` broadcast on privacy settings change, `disappearing_mode` broadcast
  to other accounts' devices, `companion_reg_refresh` relayed on `refresh_code` IQ,
  `privatestats` returns a shaped 32-byte `sign_credential` envelope.

## Remaining gaps

### 1. Notifications not emitted (11 of 29)
Not emitted: `biz_thread_data`, `biz_thread_data_bulk`, `crsc_continuation`,
`digital_commerce_subscription`, `fb:update`, `hosted`, `mediaretry` (relayed only
when a client sends it), `passkey_prologue_request`, `pay`, `psa`/`w:growth`/`waffle`
and ads/promo pushes (`w:growth` / Waffle group). Most are ads, promo or intentionally
out-of-scope domains; client-visible messaging/session notifications are covered.

### 2. Partial or stub IQ namespaces
- **`md` passkeys (4 ops missing)**: `GetPasskeyRequestOptionsRPC`,
  `SetCompanionNonceRPC`, `SetEncryptedPairingRequestRPC`, `SetPasskeyPrologueRPC`.
- **`waffle` (9 ops)**: stubbed — `GetCertificateRPC` returns 501; encrypted payload
  ops return an empty `encryption_metadata`; state/force-suspend/delete return static
  `wf_state=0`.
- **`bot`**: `BotListRPC` returns an empty `<bot><section type="all"/></bot>`.
- **`abt`**: both `props` RPCs return a single prop (`24467`); the ~1.7k AB-prop
  catalog is not served.
- **`fb:thrift_iq`**: order lookup, token exchange/nonce, CTWA context and ad-media
  echo exist; business linking/ads account token, recovery nonce and session cookies
  are stubs or generic nonces.
- **`newsletter` IQs**: `statuses`/`status_updates`, `question_responses`,
  `my_question_responses` and `my_addons` return empty (no storage).
- **`usync`**: `features` and `bot_profile` protocols not answered; `business` is a stub.
- **`w:pay`**: PIX bank list + create/remove custom payment method only; no real payments.
- **`w:biz`**: `verified_name` and metered-messaging checkout are shaped stubs.

### 3. MEX typed-empty fallbacks (131 of 243 whatspec operations)
The remaining 131 whatspec operations (plus one extra native mobile registration
upsell ID, `GetDynamicRegistrationUpsells` = `28809288025418238`) return typed
empty skeletons. The main categories are: The main categories are:
- **Org / community admin (24)**: `OrgAdminGraphQL*` and `Org*Notification*`.
- **Contacts / CRM (26)**: `ContactDiscovery`, `ContactsDeltaSync`,
  `ContactManagerCustomerProfile*`, `CustomerManager*`, `PhoneNumberFetch`,
  `PhoneNumberSharing*`, MEX `Usync`, `CanonicalUserValid`, `WorkPublicIdentityFetchJob*`,
  `LidChangeNotification`.
- **Auth / coexistence / subscriptions / misc**: `AECompanionOnboard/Offboard`,
  `CoexCanonicalState`, `FetchReachoutTimelock` (fallback-only in Baileys),
  `FetchNewChatMessageCappingInfo` (ID known, shaped response), `LidChangeNotification`,
  group membership-form-for-join / Muse ticket variants.
- **Business ads / marketing**: CTWA reach estimates, ad-account linking and token ops
  (`CreateMarketingCampaignAction`, `CreateWhatsAppAdsIdentity`, etc.).
  (`CATALOG_ADD/EDIT/DELETE_PRODUCT` go to Facebook GraphQL in Baileys, not the WA server.)

### 4. Baileys-specific notes
- `getBotListV2` returns an empty bot list (bots intentionally out of scope).
- `fetchProps` returns only prop `24467` (`serverProps` partial).
- `REACHOUT_TIMELOCK` is fallback-only (typed empty response).
- Newsletter question/response IQs and full poll voter aggregation are not stored.
- Events, payments, business agent/CRM, passkey/waffle/account-linking flows are
  either shaped fallbacks or out of scope below.

## Intentionally out of scope
Explicitly skipped (calls, QR, passkey, AI/bots and WAM/Waffle per project policy):
- **Calls**: CRSC, call offers/terminate (`crsc_continuation` etc.).
- **QR pairing**, **passkeys** (passkey MEX/pay checks, `passkey_prologue_request`), **Waffle/WAM**
  (`WaffleXE`, `WaffleFX`, account linking, ACS, Meta One / subscriptions).
- **AI / bots**: `FetchBotProfiles`, `FetchWassBotListProfiles`, `FetchWassBotProfile`,
  `FetchDynamicAIModes`, AI agent auto-reply/SmartComposer, `NativeMLModel`, `FetchOHAIKeyConfig`.
- **Org admin / CRM / ads**: org roster/groups/channels/events GraphQL, coexistence
  onboarding/offboarding, Customer Manager / CRM custom fields, WhatsApp Ads /
  marketing campaigns / CTWA reach estimates, business thread data notifications
  (`biz_thread_data*`), digital-commerce subscription, hosted business, `fb:update`,
  `pay`, `psa`, `w:growth`, support dogfooding forms, debug-labyrinth, quick promotions,
  OIDC/external auth, native ML model.

## Suggested next priorities (if extending beyond scope)
1. **AB props catalog** — serve realistic defaults from the whatspec catalog instead of prop `24467`.
2. **Newsletter questions/polls storage** — persist question responses, `statuses` and poll votes.
3. **USync `features`** — cheap protocol addition with broad client benefit.
4. **Reachout timelock / group MEX leftovers** — replace shaped fallbacks with stored state.

## Verification status (2026-12-30)

- `mix test`: **9 / 9 passed** (dashboard LiveView smoke, auth rejection, error views).
  Test config isolates `WA_DATA_DIR` (defaults to system tmp) and `WA_TEST_MOBILE_PORT`
  (default `15222`) so `mix test` can run alongside a live server.
- Harness suites against live server:
  - PASS `harness/whatsapp_rust_mobile.sh` — mobile OTP `/v2` registration, Noise TCP login, E2EE DM.
  - PASS `harness/server_features.sh` — pairing, app-state sync IQ, media delete, keepalive, session replacement.
  - PASS `harness/features_v2.sh` — document media HM↔Nim, groups, communities, group photos, business, newsletters, devices.
  - PASS `harness/groups_media.sh` — group + media flows.
  - FAIL `harness/whatsapp_rust_link.sh` — pairing/link succeeds (devices `[0, 1]`), but fails at
    `2b. DMs primary <-> HM companion` (`HM companion did not receive primary DM`). Open issue
    in companion DM fan-out for linked HM companions (not yet investigated).
  - Note: harness `.sh` scripts default `PROXY` to `http://127.0.0.1:8080` (Burp) via `${PROXY:-...}`,
    so `PROXY=""` in the environment is not enough — pass `-proxy ""` where supported or run a copy
    with `PROXY=""`.
- **Physical Android login test (Redmi Note 10 5G, stock Android 14, WhatsApp 2.27.2.2):**
  - **PASS** — number `358401234567` registered via `/v2/exist` → `/v2/code` (OTP) → `/v2/register`,
    logged in over Noise TCP, appears in `/api/stats` `connected_jids` as
    `358401234567@s.whatsapp.net`, and reaches the main WhatsApp `Chats` tab. Verified persistent
    across cold app restarts.
  - Runs with **no Frida, no proxies, no DNAT and zero iptables rules on the phone**:
    statically patched APK built by `pairing/android/patch_apk.py` bundles a native
    `libprivwa_redirect.so` (hooks bionic `__netdClientDispatch` `connect`/`sendto`/`sendmsg`
    slots to the WAN Pinggy `public_host` endpoint) plus a `PrivWa` overlay bubble menu
    (`Fetch URL`, `Save & Apply`, `Save & Restart App`) that switches the server live via JNI
    when the Pinggy domain rotates.
- `whatspec` offline Python/Node suites:
  - Passing: `tests/conformance/test_capture.py` (9/9), `scripts/tests/test_snapshot_validation.py` (11/11),
    `tests/retry/review-gates.mjs` (6 checks).
  - Expected baseline mismatch on locally regenerated `generated/` (`2.3000.1060855192`,
    schema 4.5.0) vs upstream tests pinned to `2.3000.1054751086`:
    `scripts/tests/test_bundle_fixtures.py` and `test_snapshot_baselines.py` report version/count drift.
  - Rust `cargo test` not run on this machine (Rust toolchain/cargo not installed).

## Bugs found & fixed during verification (2026-12-29 / 2026-12-30)

- **Media port fix**: `media_conn` and `url_host_for_state` returned `127.0.0.1` without the
  HTTPS port for nil/`web?` peer IP, causing clients to POST to port 443. Local/loopback sessions
  now advertise `127.0.0.1:<https_port>` unless `WA_MEDIA_HOST_FORCE` is set.
- **Mobile `/v2/register` `lid` format**: native Android `register/1` only returned
  `%{"status": "ok", "login": phone}`; Android 2.27 then threw `Required value was null` (missing
  `lid`) or failed `getVerifiedRegistrationDetails` when `lid` carried an `@lid` suffix.
  `MobileRegistration.register/1` now includes `"lid" => Integer.to_string(account.lid_user)`
  (bare numeric digits, matching the client's `LidUserJid` constructor validation).
- **`lid-pn-mapping` login push**: Android 2.27's reader thread throws `NoSuchElementException`
  (`Collection contains no element matching the predicate`) on the extra `<mapping>` notification
  (`lid` already arrives in `<success>`). It is now opt-in via `WA_LID_PN_PUSH=1` (default off).
- **`GetDynamicRegistrationUpsells` typed-empty shape**: default `%{}` (`{"data":{}}`) for query
  ID `28809288025418238` left Android's `RegistrationUpSellUseCase` / Pando `WaMexCallBuilder`
  continuation suspended on a modal `Connecting…` dialog on `Profile info`. Added typed fallback
  `%{"xwa2_dynamic_reg_upsells" => []}` in `WA.Session.MEX.Fallback`, after which profile setup
  completes into the main `Chats` screen.

## Bugs fixed after WA Web live sweep (2026-12-31)

1. **WA Web media upload** (`MediaController`): the uploader first POSTs `?resume=1`; WA Web requires
   a 404 (`MediaNotFoundError` -> normal upload) or `{"resume": "complete", ...}`. Upload response `url`
   now uses the `media_conn` host (`WA.Features.Media.url_host_for_state/1`, `mmg.whatsapp.net`) instead
   of `:media_host`, fixing `Rejected media url: other_host`.
2. **Keepalive ping** (`WA.Session`): now `<iq xmlns="urn:xmpp:ping" ...>` addressed to the client with
   `from="s.whatsapp.net"` — WA Web answers `urn:xmpp:ping` and rejected `w:p`.
3. **Business profile IQ**: `<profile>` carries `tag`, only non-empty `address`/`email`/`description`/
   `website` nodes, and `cover_photo` only with a valid URL (`contentString()` / `new URL()` threw).
4. **USync `business`**: includes `<verified_name verified_level="unknown"/>` so WA Web gets a non-null
   `verifiedName` (it dereferences `verifiedName.isApi`).
5. **MEX `FetchTextStatusList`** (`24072923595647473`): returns stored status text/ts per requested jid
   (fixes `No response for jid in batch`).
6. **Presence**: `from` is sent as `<lid_user>@lid` (`WASmaxPresenceServerUpdateRPC` requires LID user
   or group JID); presence no longer fails `SmaxParsingFailure`.
7. **Privatestats (`xmlns="privatestats"`)**: real Ed25519 scalar multiplication via new Nim codec
   commands (`0x09` base mult, `0x0A` point mult; server scalar stored in `:config`). Returns
   `signed = s*blinded`, `acs_public_key = s*B`; verified with WA Web's own `unblindToken()`.

Not server bugs (client-side, verified): WA Web sends only app-state **fetches** (no `<patch>` uploads),
so `syncd: uploadSuccessful: unexpected server version (0)` is not caused by a server patch ack; the
`secret unset` thread-HMAC warnings come from `threadIdUserSecret` delivered only via history sync.

Companion DM note: primary -> HM companion DM after HM messages first fails with Signal MAC mismatch
in HM/Rust session addressing (HM's LID `from` keys Rust's session, then sending to PN creates a second
session). Nim and zapo companions pass both ways (`whatsapp_rust_link.sh` minus HM step).

## Bugs fixed after WA Web live sweep (2026-12-31)

1. **WA Web media upload** (`MediaController`): the uploader first POSTs `?resume=1`; WA Web requires
   a 404 (`MediaNotFoundError` -> normal upload) or `{"resume": "complete", ...}`. Upload response `url`
   now uses the `media_conn` host (`WA.Features.Media.url_host_for_state/1`, `mmg.whatsapp.net`) instead
   of `:media_host`, fixing `Rejected media url: other_host`.
2. **Keepalive ping** (`WA.Session`): now `<iq xmlns="urn:xmpp:ping" ...>` addressed to the client with
   `from="s.whatsapp.net"` — WA Web answers `urn:xmpp:ping` and rejected `w:p`.
3. **Business profile IQ**: `<profile>` carries `tag`, only non-empty `address`/`email`/`description`/
   `website` nodes, and `cover_photo` only with a valid URL (`contentString()` / `new URL()` threw).
4. **USync `business`**: includes `<verified_name verified_level="unknown"/>` so WA Web gets a non-null
   `verifiedName` (it dereferences `verifiedName.isApi`).
5. **MEX `FetchTextStatusList`** (`24072923595647473`): returns stored status text/ts per requested jid
   (fixes `No response for jid in batch`).
6. **Presence**: `from` is sent as `<lid_user>@lid` (`WASmaxPresenceServerUpdateRPC` requires LID user
   or group JID); presence no longer fails `SmaxParsingFailure`.
7. **Privatestats (`xmlns="privatestats"`)**: real Ed25519 scalar multiplication via new Nim codec
   commands (`0x09` base mult, `0x0A` point mult; server scalar stored in `:config`). Returns
   `signed = s*blinded`, `acs_public_key = s*B`; verified with WA Web's own `unblindToken()`.

Not server bugs (client-side, verified): WA Web sends only app-state **fetches** (no `<patch>` uploads),
so `syncd: uploadSuccessful: unexpected server version (0)` is not caused by a server patch ack; the
`secret unset` thread-HMAC warnings come from `threadIdUserSecret` delivered only via history sync.

Companion DM note: primary -> HM companion DM after HM messages first fails with Signal MAC mismatch
in HM/Rust session addressing (HM's LID `from` keys Rust's session, then sending to PN creates a second
session). Nim and zapo companions pass both ways (`whatsapp_rust_link.sh` minus HM step).

## More fixes from second WA Web probe pass (2026-12-31, later)

8. **Phone-number lookup (`queryWidExists` → New chat / group member search) was broken** in two ways:
   - WA Web's USync `<contact>` query content can be `+<digits>@c.us` (from `Wid.toString()`); the phone
     regex rejected it (`type="invalid"`, lookup null). USync now strips any `@domain` suffix and
     normalizes to `+<digits>`.
   - Implemented MEX `ContactDiscovery` (`29259231387032955`) backed by the account store
     (`WA.Session.MEX.ContactDiscovery`) returning `xwa2_contact_discovery.results` with
     `XWA2PhoneDiscoveryOutput` (`phone_status` `IN`/`OUT`, `raw_pn`, `normalized_phone`, `lid`).
     Verified: `queryWidExists` returns the account LID for existing numbers and null for unknown ones.
9. **Group creation response parse** (`w:g2` `<create>`): WA Web's `WASmaxGroupsCreateRPC` failed to parse
   (`GroupAlreadyExists` matched instead, so UI said "group creation failed" although the group was
   created server-side). Two causes fixed:
   - `w:g2` `<iq type="result">` `from` was `s.whatsapp.net`; group parsers assert `g.us` domain. Now
     `push_iq_result` sets `from` to the request `to` (`g.us` or `<id>@g.us`) for `xmlns="w:g2"`.
   - `<membership_approval_mode><group_join state="off">` fails WA Web's parser (only literal `"on"` is
     accepted); omitted when join approval is disabled (`group_node` in `GroupIQ`).
   Verified: WA Web now creates the group and enters the chat and sends a message.
10. **USync `<business>`**: only emitted for accounts with a stored business profile — previously every
    user was labelled "Business account" in group search.

Known remaining group gap: after creating a group, WA Web's chat has "Unknown subject" and its group
send fails sender-key distribution with `0 lid participants & 2 pn participants, group type: lid` —
our group model/participants are PN (`participant_node` `jid` = PN, `addressing_mode="pn"`) while this
WA Web build treats groups as LID-addressed. Group messaging itself passes in lib harnesses
(`offline_queue_docker.sh` etc.). Also unit tests: 23 passing.

## More fixes from second WA Web probe pass (2026-12-31, later)

8. **Phone-number lookup (`queryWidExists` → New chat / group member search) was broken** in two ways:
   - WA Web's USync `<contact>` query content can be `+<digits>@c.us` (from `Wid.toString()`); the phone
     regex rejected it (`type="invalid"`, lookup null). USync now strips any `@domain` suffix and
     normalizes to `+<digits>`.
   - Implemented MEX `ContactDiscovery` (`29259231387032955`) backed by the account store
     (`WA.Session.MEX.ContactDiscovery`) returning `xwa2_contact_discovery.results` with
     `XWA2PhoneDiscoveryOutput` (`phone_status` `IN`/`OUT`, `raw_pn`, `normalized_phone`, `lid`).
     Verified: `queryWidExists` returns the account LID for existing numbers and null for unknown ones.
9. **Group creation response parse** (`w:g2` `<create>`): WA Web's `WASmaxGroupsCreateRPC` failed to parse
   (`GroupAlreadyExists` matched instead, so UI said "group creation failed" although the group was
   created server-side). Two causes fixed:
   - `w:g2` `<iq type="result">` `from` was `s.whatsapp.net`; group parsers assert `g.us` domain. Now
     `push_iq_result` sets `from` to the request `to` (`g.us` or `<id>@g.us`) for `xmlns="w:g2"`.
   - `<membership_approval_mode><group_join state="off">` fails WA Web's parser (only literal `"on"` is
     accepted); omitted when join approval is disabled (`group_node` in `GroupIQ`).
   Verified: WA Web now creates the group and enters the chat and sends a message.
10. **USync `<business>`**: only emitted for accounts with a stored business profile — previously every
    user was labelled "Business account" in group search.

Known remaining group gap: after creating a group, WA Web's chat has "Unknown subject" and its group
send fails sender-key distribution with `0 lid participants & 2 pn participants, group type: lid` —
our group model/participants are PN (`participant_node` `jid` = PN, `addressing_mode="pn"`) while this
WA Web build treats groups as LID-addressed. Group messaging itself passes in lib harnesses
(`offline_queue_docker.sh` etc.). Also unit tests: 23 passing.

## Group LID addressing (2026-12-31, LID group pass)

- New groups default to **`addressing_mode="lid"`** per current official WhatsApp / WA Web behavior
  (WA Web defaults new groups to LID addressing; whatspec `WASmaxGroupsCreateRPC` marks LID via
  `<created_as_lid/>` or `<addressing_mode_override mode="lid"/>`). Overrides:
  `<create addressing_mode="pn">` / `<addressing_mode_override mode="pn">` force PN. No client-type heuristics.
- For `addressing_mode="lid"` groups:
  - `group_node`: `addressing_mode="lid"`, `<participant jid="<lid>@lid" lid="<lid>@lid" phone_number="<pn>@s.whatsapp.net">`,
    LID `creator` and `s_o` (matches whatspec `groupInfoParticipantMixins` `ParticipantWithJidAndLid` and
    WA Web's `[lid group]` phone-mapping check).
  - `notify_group` and `GroupMembers` responses apply the group's addressing mode to `<participant>`s
    (`participant` / `to` in LID user JIDs).
  - Group message routing delivers LID groups to member LID device JIDs with LID `participant`.
  - Lib clients (HM/Nim/rust) are not special-cased; `addressing_mode="pn"` can still be forced via request.
- Verified with official WA Web: group creation succeeds; `<query>` `<group>` XML is LID-consistent
  (`addressing_mode="lid"`, LID creator, LID participants with `phone_number`).
- **Remaining WA Web-internal blocker for group message send**: WA Web's group query job stores
  `groupInfo.owner` and participants as PN (`...@c.us`) on initial group creation, and its post-query
  handler (`WAWebGroupInfoJob`-style code) unconditionally pushes `{id: owner, lid: owner}` for `owner`
  assuming `owner` is LID when `creatorPn` is set — throwing `asUserLidOrThrow: userWid is not a lid:
  ...c.us`. That aborts the post-query update, so DB `participants` stay PN while
  `groupMetadata.isLidAddressingMode` is `true`, and WA Web's sender-key distribution still logs
  `0 lid participants & 2 pn participants group type: lid` (chat list shows "Unknown subject" until
  group info refresh succeeds). Needs follow-up investigation of which parser attribute WA Web's
  group-info query job uses for `owner` (candidate: `creator` vs `s_o` handling in its group-query mapper).

## Group LID addressing (2026-12-31, LID group pass)

- New groups default to **`addressing_mode="lid"`** per current official WhatsApp / WA Web behavior
  (WA Web defaults new groups to LID addressing; whatspec `WASmaxGroupsCreateRPC` marks LID via
  `<created_as_lid/>` or `<addressing_mode_override mode="lid"/>`). Overrides:
  `<create addressing_mode="pn">` / `<addressing_mode_override mode="pn">` force PN. No client-type heuristics.
- For `addressing_mode="lid"` groups:
  - `group_node`: `addressing_mode="lid"`, `<participant jid="<lid>@lid" lid="<lid>@lid" phone_number="<pn>@s.whatsapp.net">`,
    LID `creator` and `s_o` (matches whatspec `groupInfoParticipantMixins` `ParticipantWithJidAndLid` and
    WA Web's `[lid group]` phone-mapping check).
  - `notify_group` and `GroupMembers` responses apply the group's addressing mode to `<participant>`s
    (`participant` / `to` in LID user JIDs).
  - Group message routing delivers LID groups to member LID device JIDs with LID `participant`.
  - Lib clients (HM/Nim/rust) are not special-cased; `addressing_mode="pn"` can still be forced via request.
- Verified with official WA Web: group creation succeeds; `<query>` `<group>` XML is LID-consistent
  (`addressing_mode="lid"`, LID creator, LID participants with `phone_number`).
- **Remaining WA Web-internal blocker for group message send**: WA Web's group query job stores
  `groupInfo.owner` and participants as PN (`...@c.us`) on initial group creation, and its post-query
  handler (`WAWebGroupInfoJob`-style code) unconditionally pushes `{id: owner, lid: owner}` for `owner`
  assuming `owner` is LID when `creatorPn` is set — throwing `asUserLidOrThrow: userWid is not a lid:
  ...c.us`. That aborts the post-query update, so DB `participants` stay PN while
  `groupMetadata.isLidAddressingMode` is `true`, and WA Web's sender-key distribution still logs
  `0 lid participants & 2 pn participants group type: lid` (chat list shows "Unknown subject" until
  group info refresh succeeds). Needs follow-up investigation of which parser attribute WA Web's
  group-info query job uses for `owner` (candidate: `creator` vs `s_o` handling in its group-query mapper).
