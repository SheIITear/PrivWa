## Sharded key-value persistence for auth / LID / app-state / message / Signal stores.
##
## Why sharded instead of one JSON file per store:
##   - A single monolithic `sessions.json` / `lid_mappings.json` / `messages.json`
##     must be fully re-serialized and re-written on EVERY mutation (O(N) I/O per
##     message, O(N) parse on startup). With 100k sessions that is megabytes of
##     disk churn per ratchet step.
##   - `ShardedKv` spreads records across N hash-bucket files (`shard_XX.json`).
##     In-memory `values` is the hot cache; only the shards containing changed
##     keys are marked dirty and re-written (O(N / numShards)), coalesced and
##     dispatched to the background writer thread by `StoreFlusher`.
##   - Writes are atomic (temp file + rename), so a crash mid-flush cannot leave
##     a half-written store. Every shard is independent and self-contained.
##
## Per-record persistence model, bounded to `numShards` files, e.g.
##   ks_sessions/shard_00.json = { "123@s.whatsapp.net": "base64(session)" }

import std/[json, os, tables, strutils, options]
import coalesced_store
export coalesced_store

const DefaultShardCount* = 32

func fnv1a*(s: string): uint32 {.inline.} =
  ## Stable cross-process FNV-1a hash (Nim's `hash` is not guaranteed stable
  ## across compiler versions; shard assignment must be deterministic on disk).
  result = 2166136261'u32
  for c in s:
    result = (result xor uint32(c.byte)) * 16777619'u32

type
  ShardedKv* = ref object
    dir*: string
    numShards*: int
    values*: Table[string, string]  ## key -> JSON-encoded value string (hot cache)
    dirtyShards*: seq[bool]         ## per-shard dirty flag
    flusher*: StoreFlusher
    name*: string                   ## flusher registration name

proc newShardedKv*(dir: string, numShards: int = DefaultShardCount,
                   flusher: StoreFlusher = nil,
                   name: string = ""): ShardedKv =
  ShardedKv(
    dir: dir,
    numShards: numShards,
    values: initTable[string, string](),
    dirtyShards: newSeq[bool](numShards),
    flusher: flusher,
    name: name,
  )

proc shardFor*(kv: ShardedKv, key: string): int {.inline.} =
  int(fnv1a(key) mod uint32(kv.numShards))

proc shardPath*(kv: ShardedKv, idx: int): string {.inline.} =
  kv.dir / "shard_" & toLowerAscii(toHex(idx, 2)) & ".json"

proc put*(kv: ShardedKv, key, valueJson: string) =
  ## Insert/update a record. `valueJson` is a pre-serialized JSON value.
  kv.values[key] = valueJson
  kv.dirtyShards[kv.shardFor(key)] = true
  if kv.flusher != nil and kv.name.len > 0:
    kv.flusher.markStoreDirty(kv.name)

proc putIfChanged*(kv: ShardedKv, key, valueJson: string): bool =
  ## Update only if the serialized value differs from the cached value.
  ## Avoids marking shards dirty when a ratchet step produced no persisted delta.
  if key in kv.values and kv.values[key] == valueJson:
    return false
  kv.put(key, valueJson)
  true

proc get*(kv: ShardedKv, key: string): Option[string] {.inline.} =
  if key in kv.values:
    result = some(kv.values[key])

proc hasKey*(kv: ShardedKv, key: string): bool {.inline.} =
  key in kv.values

proc del*(kv: ShardedKv, key: string) =
  if key in kv.values:
    kv.values.del(key)
    kv.dirtyShards[kv.shardFor(key)] = true
    if kv.flusher != nil and kv.name.len > 0:
      kv.flusher.markStoreDirty(kv.name)

proc len*(kv: ShardedKv): int {.inline.} = kv.values.len
proc clear*(kv: ShardedKv) =
  kv.values.clear()
  for i in 0 ..< kv.numShards:
    kv.dirtyShards[i] = true
  if kv.flusher != nil and kv.name.len > 0:
    kv.flusher.markStoreDirty(kv.name)

iterator pairs*(kv: ShardedKv): tuple[key, value: string] =
  for k, v in kv.values:
    yield (k, v)

proc load*(kv: ShardedKv): bool =
  ## Load all shard files once at startup. Returns true if any shard existed.
  if not dirExists(kv.dir):
    return false
  result = false
  for i in 0 ..< kv.numShards:
    let path = kv.shardPath(i)
    if not fileExists(path):
      continue
    try:
      let obj = parseJson(readFile(path))
      if obj.kind == JObject:
        for k, v in obj.pairs:
          kv.values[k] = $v
        result = true
    except CatchableError as e:
      stderr.writeLine("warn: failed to load shard " & path & ": " & e.msg)
  for i in 0 ..< kv.numShards:
    kv.dirtyShards[i] = false

proc shardSnapshot*(kv: ShardedKv, idx: int): StoreSnapshot =
  ## Build the serialized content of a single shard from the hot cache.
  ## Concatenates pre-serialized JSON values directly — no parseJson churn.
  var buf = newStringOfCap(256)
  buf.add('{')
  var first = true
  for k, v in kv.values:
    if kv.shardFor(k) == idx:
      if not first: buf.add(',')
      first = false
      buf.add(escapeJson(k))
      buf.add(':')
      buf.add(v)
  buf.add('}')
  (kv.shardPath(idx), buf)

proc snapshots*(kv: ShardedKv): seq[StoreSnapshot] =
  ## Return snapshots for ONLY dirty shards, then clear their dirty flags.
  ## Called on the event loop (CPU-only), dispatched by StoreFlusher.
  for i in 0 ..< kv.numShards:
    if kv.dirtyShards[i]:
      result.add(kv.shardSnapshot(i))
      kv.dirtyShards[i] = false

proc flushSync*(kv: ShardedKv): int =
  ## Synchronous atomic write of all dirty shards (for disconnect / tests).
  createDir(kv.dir)
  let snaps = kv.snapshots()
  for s in snaps:
    let tmp = s.path & ".tmp"
    writeFile(tmp, s.content)
    moveFile(tmp, s.path)
  snaps.len

proc save*(kv: ShardedKv) =
  if kv.flusher != nil and kv.name.len > 0:
    kv.flusher.markStoreDirty(kv.name)
  else:
    discard kv.flushSync()
