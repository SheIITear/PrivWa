## In-memory recent-message cache with sharded disk persistence.
## Keeps the last N messages per chat for edit/revoke/retry resolution without
## hitting disk on every message; persists only dirty chats via StoreFlusher.

import std/[json, os, tables, options]
import coalesced_store, sharded_kv

type
  CachedMessage* = object
    id*: string
    remoteJid*: string
    senderJid*: string
    fromMe*: bool
    text*: string
    timestamp*: int64

  MessageStore* = ref object
    storePath*: string
    maxPerChat*: int
    chats*: Table[string, seq[CachedMessage]]  ## chatJid -> recent messages (oldest first)
    chatKv*: ShardedKv                         ## chatJid -> JSON array (sharded)
    dirtyChats*: Table[string, bool]
    dirty*: bool
    flusher*: StoreFlusher

proc newMessageStore*(storePath: string, maxPerChat: int = 200): MessageStore =
  result = MessageStore(storePath: storePath, maxPerChat: maxPerChat,
                        chats: initTable[string, seq[CachedMessage]](),
                        dirtyChats: initTable[string, bool](), dirty: false)
  result.chatKv = newShardedKv(storePath / "msg_chats")

proc serializeChat(list: seq[CachedMessage]): string =
  var arr = newJArray()
  for m in list:
    arr.add(%*{
      "id": m.id, "remoteJid": m.remoteJid, "senderJid": m.senderJid,
      "fromMe": m.fromMe, "text": m.text, "timestamp": m.timestamp,
    })
  $arr

proc deserializeChat(data: JsonNode): seq[CachedMessage] =
  result = @[]
  for item in data:
    result.add(CachedMessage(
      id: item.getOrDefault("id").getStr(),
      remoteJid: item.getOrDefault("remoteJid").getStr(),
      senderJid: item.getOrDefault("senderJid").getStr(),
      fromMe: (if item.hasKey("fromMe"): item["fromMe"].getBool() else: false),
      text: item.getOrDefault("text").getStr(),
      timestamp: (if item.hasKey("timestamp"): item["timestamp"].getInt().int64 else: 0'i64),
    ))

proc addMessage*(ms: MessageStore, msg: CachedMessage) =
  if msg.id.len == 0 or msg.remoteJid.len == 0: return
  var list: seq[CachedMessage]
  if msg.remoteJid in ms.chats:
    list = ms.chats[msg.remoteJid]
    for i, m in list:
      if m.id == msg.id:
        list[i] = msg
        ms.chats[msg.remoteJid] = list
        ms.dirtyChats[msg.remoteJid] = true
        ms.dirty = true
        return
  list.add(msg)
  if list.len > ms.maxPerChat:
    list = list[^ms.maxPerChat .. ^1]
  ms.chats[msg.remoteJid] = list
  ms.dirtyChats[msg.remoteJid] = true
  ms.dirty = true

proc findMessage*(ms: MessageStore, chatJid, msgId: string): Option[CachedMessage] =
  if chatJid notin ms.chats: return
  for m in ms.chats[chatJid]:
    if m.id == msgId:
      return some(m)

proc serialize*(ms: MessageStore): string =
  ## Legacy full snapshot (kept for tests / one-shot export).
  var root = newJObject()
  for jid, list in ms.chats:
    root[jid] = parseJson(serializeChat(list))
  $root

proc flushDirty*(ms: MessageStore): seq[StoreSnapshot] =
  for jid in ms.dirtyChats.keys:
    ms.chatKv.put(jid, serializeChat(ms.chats.getOrDefault(jid, @[])))
  ms.dirtyChats.clear()
  ms.dirty = false
  ms.chatKv.snapshots()

proc load*(ms: MessageStore): bool =
  var loaded = ms.chatKv.load()
  # One-time migration from legacy messages.json
  let legacy = ms.storePath / "messages.json"
  if fileExists(legacy):
    try:
      let root = parseJson(readFile(legacy))
      for jid, arr in root.pairs:
        ms.chatKv.put(jid, $arr)
      discard ms.chatKv.flushSync()
      removeFile(legacy)
      loaded = true
    except CatchableError: discard
  for jid, v in ms.chatKv.values:
    try: ms.chats[jid] = deserializeChat(parseJson(v))
    except CatchableError: discard
  ms.dirtyChats.clear()
  ms.dirty = false
  loaded

proc save*(ms: MessageStore) =
  if ms.flusher != nil:
    ms.flusher.markStoreDirty("messages")
  else:
    for snap in ms.flushDirty():
      createDir(snap.path.parentDir())
      let tmp = snap.path & ".tmp"
      writeFile(tmp, snap.content)
      moveFile(tmp, snap.path)
