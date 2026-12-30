## Persistence for App State Sync keys, collection versions, and LTHash state.
## Collection state: { name, version, hash (128-byte LTHash), indexValueMacs }.
##
## Keys and collections live in two independent ShardedKv directories so a
## patch-MAC/LTHash update (frequent) never rewrites the sync keys (rare),
## and only dirty shards are written on flush.

import std/[json, os, tables, strutils, base64]
import ../protocol/wa_app_state
import coalesced_store, sharded_kv

type
  CollectionState* = object
    version*: uint64
    hash*: array[LtHashSize, byte]
    ## keyHash (base64 indexMac) -> valueMac (last known value MAC)
    indexValueMacs*: Table[string, string]

  AppStateStore* = ref object
    storePath*: string
    keys*: Table[string, seq[byte]]         ## hex keyId -> 32-byte keyData (hot cache)
    keyKv*: ShardedKv                       ## sharded key persistence
    collections*: Table[string, CollectionState]
    colKv*: ShardedKv                       ## sharded collection persistence
    dirtyKeys*: Table[string, bool]
    dirtyCols*: Table[string, bool]
    flusher*: StoreFlusher

proc newAppStateStore*(storePath: string): AppStateStore =
  result = AppStateStore(storePath: storePath,
                         keys: initTable[string, seq[byte]](),
                         collections: initTable[string, CollectionState](),
                         dirtyKeys: initTable[string, bool](),
                         dirtyCols: initTable[string, bool]())
  result.keyKv = newShardedKv(storePath / "app_state_keys")
  result.colKv = newShardedKv(storePath / "app_state_cols")

proc storePath*(s: AppStateStore): string = s.storePath

proc toHex*(data: openArray[byte]): string =
  const d = "0123456789abcdef"
  result = newStringOfCap(data.len * 2)
  for b in data:
    result.add(d[int(b shr 4)])
    result.add(d[int(b and 0xF)])

proc fromHex*(s: string): seq[byte] =
  result = @[]
  var i = 0
  while i + 1 < s.len:
    result.add(parseHexInt(s[i .. i + 1]).byte)
    i += 2

proc serializeCollection(st: CollectionState): string =
  var c = newJObject()
  c["version"] = %st.version
  c["hash"] = %toHex(st.hash)
  var ivm = newJObject()
  for k, v in st.indexValueMacs: ivm[k] = %v
  c["indexValueMacs"] = ivm
  $c

proc deserializeCollection(data: JsonNode): CollectionState =
  result = CollectionState(
    version: (if data.hasKey("version"): data["version"].getInt().uint64 else: 0'u64),
    hash: array[LtHashSize, byte].default,
    indexValueMacs: initTable[string, string]())
  if data.hasKey("hash"):
    let hb = fromHex(data["hash"].getStr())
    if hb.len == LtHashSize:
      for i in 0..<LtHashSize: result.hash[i] = hb[i]
  if data.hasKey("indexValueMacs"):
    for k, v in data["indexValueMacs"].pairs:
      result.indexValueMacs[k] = v.getStr()

proc serialize*(s: AppStateStore): string =
  ## Legacy full snapshot (kept for tests / one-shot export).
  var root = newJObject()
  var keysObj = newJObject()
  for kid, data in s.keys: keysObj[kid] = %encode(data)
  root["keys"] = keysObj
  var colsObj = newJObject()
  for name, st in s.collections: colsObj[name] = parseJson(serializeCollection(st))
  root["collections"] = colsObj
  pretty(root)

proc flushDirty*(s: AppStateStore): seq[StoreSnapshot] =
  for kid in s.dirtyKeys.keys:
    s.keyKv.put(kid, $(%encode(s.keys.getOrDefault(kid, @[]))))
  s.dirtyKeys.clear()
  for name in s.dirtyCols.keys:
    s.colKv.put(name, serializeCollection(s.collections[name]))
  s.dirtyCols.clear()
  result = s.keyKv.snapshots()
  for snap in s.colKv.snapshots():
    result.add(snap)

proc load*(s: AppStateStore): bool =
  let keysLoaded = s.keyKv.load()
  let colsLoaded = s.colKv.load()
  var loaded = keysLoaded or colsLoaded
  # One-time migration from legacy app_state.json
  let legacy = s.storePath / "app_state.json"
  if fileExists(legacy):
    try:
      let root = parseJson(readFile(legacy))
      if root.hasKey("keys"):
        for kid, v in root["keys"].pairs:
          s.keyKv.put(kid, $(%v.getStr()))
      if root.hasKey("collections"):
        for name, c in root["collections"].pairs:
          s.colKv.put(name, $c)
      discard s.keyKv.flushSync()
      discard s.colKv.flushSync()
      removeFile(legacy)
      loaded = true
    except CatchableError: discard
  for kid, v in s.keyKv.values:
    try: s.keys[kid] = cast[seq[byte]](decode(parseJson(v).getStr()))
    except CatchableError: discard
  for name, v in s.colKv.values:
    try: s.collections[name] = deserializeCollection(parseJson(v))
    except CatchableError: discard
  s.dirtyKeys.clear()
  s.dirtyCols.clear()
  loaded

proc addKey*(s: AppStateStore, keyId: seq[byte], keyData: seq[byte]) =
  if keyId.len > 0 and keyData.len == 32:
    let h = toHex(keyId)
    s.keys[h] = keyData
    s.dirtyKeys[h] = true

proc getKey*(s: AppStateStore, keyId: seq[byte]): seq[byte] =
  s.keys.getOrDefault(toHex(keyId), @[])

proc getCollection*(s: AppStateStore, name: string): CollectionState =
  s.collections.getOrDefault(name, CollectionState(
    version: 0, hash: array[LtHashSize, byte].default,
    indexValueMacs: initTable[string, string]()))

proc setCollection*(s: AppStateStore, name: string, st: CollectionState) =
  s.collections[name] = st
  s.dirtyCols[name] = true

proc saveNow*(s: AppStateStore) =
  if s.storePath.len == 0: return
  for snap in s.flushDirty():
    createDir(snap.path.parentDir())
    let tmp = snap.path & ".tmp"
    writeFile(tmp, snap.content)
    moveFile(tmp, snap.path)

proc save*(s: AppStateStore) =
  if s.flusher != nil:
    s.flusher.markStoreDirty("app_state")
  else:
    s.saveNow()
