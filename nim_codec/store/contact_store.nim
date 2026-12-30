## Contact and chat metadata store (sharded, hot in-memory cache).
##
## Two hash-bucketed collections, persisted independently:
##   contacts/shard_XX.json : { "<jid>": {"jid":..,"pnJid":..,"lidJid":..,
##                                        "fullName":..,"firstName":..,
##                                        "username":..,"pushName":..} }
##   chats/shard_XX.json    : { "<jid>": {"jid":..,"name":..,"archived":..,
##                                        "pinned":..,"muteEndTime":..,
##                                        "unreadCount":..,"ephemeralExpiration":..} }
##
## Fed by history sync (pushnames, inlineContacts, conversations) and by
## incoming message pushNames. Only shards containing changed keys are
## rewritten on flush (O(N/shards) per mutation, atomic temp+rename writes).

import std/[tables, json, os]
import ../protocol/wa_binary
import coalesced_store, sharded_kv

type
  ContactRecord* = object
    jid*: string
    pnJid*: string
    lidJid*: string
    fullName*: string
    firstName*: string
    username*: string
    pushName*: string

  ChatMeta* = object
    jid*: string
    name*: string
    archived*: bool
    pinned*: uint64
    muteEndTime*: uint64
    unreadCount*: uint64
    ephemeralExpiration*: uint64

  ContactStore* = ref object
    contacts*: Table[string, ContactRecord]
    chats*: Table[string, ChatMeta]
    dirtyContacts*: Table[string, bool]
    dirtyChats*: Table[string, bool]
    contactKv*: ShardedKv
    chatKv*: ShardedKv
    storePath*: string
    dirty*: bool
    flusher*: StoreFlusher

proc newContactStore*(storePath: string): ContactStore =
  result = ContactStore(
    contacts: initTable[string, ContactRecord](),
    chats: initTable[string, ChatMeta](),
    dirtyContacts: initTable[string, bool](),
    dirtyChats: initTable[string, bool](),
    storePath: storePath,
  )
  result.contactKv = newShardedKv(storePath / "contacts")
  result.chatKv = newShardedKv(storePath / "chats")

proc normalizeUserJid*(jid: string): string =
  ## "12345" -> "12345@s.whatsapp.net"; jids with "@" are kept as-is.
  if jid.len == 0 or '@' in jid: jid else: jid & "@" & ServerWhatsApp

proc serializeContact(c: ContactRecord): string =
  $(%*{
    "jid": c.jid, "pnJid": c.pnJid, "lidJid": c.lidJid,
    "fullName": c.fullName, "firstName": c.firstName,
    "username": c.username, "pushName": c.pushName,
  })

proc deserializeContact(jid: string, data: JsonNode): ContactRecord =
  ContactRecord(
    jid: (if data.hasKey("jid"): data["jid"].getStr else: jid),
    pnJid: (if data.hasKey("pnJid"): data["pnJid"].getStr else: ""),
    lidJid: (if data.hasKey("lidJid"): data["lidJid"].getStr else: ""),
    fullName: (if data.hasKey("fullName"): data["fullName"].getStr else: ""),
    firstName: (if data.hasKey("firstName"): data["firstName"].getStr else: ""),
    username: (if data.hasKey("username"): data["username"].getStr else: ""),
    pushName: (if data.hasKey("pushName"): data["pushName"].getStr else: ""),
  )

proc serializeChat(c: ChatMeta): string =
  $(%*{
    "jid": c.jid, "name": c.name, "archived": c.archived,
    "pinned": c.pinned, "muteEndTime": c.muteEndTime,
    "unreadCount": c.unreadCount,
    "ephemeralExpiration": c.ephemeralExpiration,
  })

proc deserializeChat(jid: string, data: JsonNode): ChatMeta =
  ChatMeta(
    jid: (if data.hasKey("jid"): data["jid"].getStr else: jid),
    name: (if data.hasKey("name"): data["name"].getStr else: ""),
    archived: (if data.hasKey("archived"): data["archived"].getBool else: false),
    pinned: (if data.hasKey("pinned"): uint64(data["pinned"].getBiggestInt) else: 0'u64),
    muteEndTime: (if data.hasKey("muteEndTime"): uint64(data["muteEndTime"].getBiggestInt) else: 0'u64),
    unreadCount: (if data.hasKey("unreadCount"): uint64(data["unreadCount"].getBiggestInt) else: 0'u64),
    ephemeralExpiration: (if data.hasKey("ephemeralExpiration"):
                            uint64(data["ephemeralExpiration"].getBiggestInt) else: 0'u64),
  )

proc markContactDirty(store: ContactStore, jid: string) =
  store.dirtyContacts[jid] = true
  store.dirty = true

proc markChatDirty(store: ContactStore, jid: string) =
  store.dirtyChats[jid] = true
  store.dirty = true

proc upsertContact*(store: ContactStore, rec: ContactRecord) =
  ## Insert or merge a contact record. Non-empty incoming fields overwrite;
  ## empty incoming fields keep the existing value.
  if rec.jid.len == 0: return
  var merged = if rec.jid in store.contacts: store.contacts[rec.jid]
               else: ContactRecord(jid: rec.jid)
  if rec.pnJid.len > 0: merged.pnJid = rec.pnJid
  if rec.lidJid.len > 0: merged.lidJid = rec.lidJid
  if rec.fullName.len > 0: merged.fullName = rec.fullName
  if rec.firstName.len > 0: merged.firstName = rec.firstName
  if rec.username.len > 0: merged.username = rec.username
  if rec.pushName.len > 0: merged.pushName = rec.pushName
  store.contacts[rec.jid] = merged
  store.markContactDirty(rec.jid)

proc setPushName*(store: ContactStore, jid: string, pushName: string) =
  ## Record a push name for a contact (history sync pushnames / message pushName).
  if jid.len == 0 or pushName.len == 0: return
  let key = normalizeUserJid(jid)
  var rec = if key in store.contacts: store.contacts[key]
            else: ContactRecord(jid: key)
  if rec.pushName == pushName: return
  rec.pushName = pushName
  store.contacts[key] = rec
  store.markContactDirty(key)

proc applyInlineContact*(store: ContactStore, pnJid, lidJid, fullName,
                         firstName, username: string) =
  ## Apply one HistorySync.inlineContacts entry. Stored under the PN jid when
  ## present (else the LID jid); an alias record is stored under the other jid
  ## so lookups by either identity resolve to the same names.
  let pn = normalizeUserJid(pnJid)
  let lid = if lidJid.len > 0 and '@' notin lidJid: lidJid & "@" & ServerLid else: lidJid
  let key = if pn.len > 0: pn else: lid
  if key.len == 0: return
  let rec = ContactRecord(jid: key, pnJid: pn, lidJid: lid,
                          fullName: fullName, firstName: firstName,
                          username: username)
  store.upsertContact(rec)
  if lid.len > 0 and lid != key:
    var alias = rec
    alias.jid = lid
    store.upsertContact(alias)
  elif pn.len > 0 and pn != key:
    var alias = rec
    alias.jid = pn
    store.upsertContact(alias)

proc getContact*(store: ContactStore, jid: string): ContactRecord =
  ## Returns an empty record (jid == "") when unknown.
  let key = normalizeUserJid(jid)
  if key in store.contacts: store.contacts[key]
  elif jid in store.contacts: store.contacts[jid]
  else: ContactRecord()

proc hasContact*(store: ContactStore, jid: string): bool =
  let key = normalizeUserJid(jid)
  key in store.contacts or jid in store.contacts

proc upsertChatMeta*(store: ContactStore, meta: ChatMeta) =
  ## Insert or merge chat metadata (non-zero / non-empty fields overwrite).
  if meta.jid.len == 0: return
  var merged = if meta.jid in store.chats: store.chats[meta.jid]
               else: ChatMeta(jid: meta.jid)
  if meta.name.len > 0: merged.name = meta.name
  if meta.archived: merged.archived = true
  if meta.pinned > 0: merged.pinned = meta.pinned
  if meta.muteEndTime > 0: merged.muteEndTime = meta.muteEndTime
  if meta.unreadCount > 0: merged.unreadCount = meta.unreadCount
  if meta.ephemeralExpiration > 0: merged.ephemeralExpiration = meta.ephemeralExpiration
  store.chats[meta.jid] = merged
  store.markChatDirty(meta.jid)

proc getChatMeta*(store: ContactStore, jid: string): ChatMeta =
  if jid in store.chats: store.chats[jid]
  else: ChatMeta(jid: jid)

proc flushDirty*(store: ContactStore): seq[StoreSnapshot] =
  ## Push only changed records into the sharded KVs and emit dirty snapshots.
  for jid in store.dirtyContacts.keys:
    if jid in store.contacts:
      store.contactKv.put(jid, serializeContact(store.contacts[jid]))
    else:
      store.contactKv.del(jid)
  store.dirtyContacts.clear()
  for jid in store.dirtyChats.keys:
    if jid in store.chats:
      store.chatKv.put(jid, serializeChat(store.chats[jid]))
    else:
      store.chatKv.del(jid)
  store.dirtyChats.clear()
  store.dirty = false
  result = store.contactKv.snapshots()
  result.add(store.chatKv.snapshots())

proc load*(store: ContactStore): bool =
  ## Load sharded contact + chat metadata shards.
  var loaded = store.contactKv.load()
  loaded = store.chatKv.load() or loaded
  for jid, val in store.contactKv.values:
    try:
      store.contacts[jid] = deserializeContact(jid, parseJson(val))
    except CatchableError: discard
  for jid, val in store.chatKv.values:
    try:
      store.chats[jid] = deserializeChat(jid, parseJson(val))
    except CatchableError: discard
  store.dirtyContacts.clear()
  store.dirtyChats.clear()
  store.dirty = false
  loaded

proc saveNow*(store: ContactStore) =
  for s in store.flushDirty():
    createDir(s.path.parentDir())
    let tmp = s.path & ".tmp"
    writeFile(tmp, s.content)
    moveFile(tmp, s.path)

proc save*(store: ContactStore) =
  if store.flusher != nil:
    store.flusher.markStoreDirty("contacts")
  else:
    store.saveNow()

proc contactCount*(store: ContactStore): int = store.contacts.len
proc chatCount*(store: ContactStore): int = store.chats.len
