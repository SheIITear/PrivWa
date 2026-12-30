## Coalescing, non-blocking persistence for auth / LID / app-state / message stores.
##
## Design:
##   - Stores stay hot in memory and mark themselves dirty on mutation.
##   - `flush` runs on the event loop: serializes dirty stores to strings (fast,
##     CPU-only) and hands the snapshots to a single background writer thread,
##     so the event loop never blocks on disk I/O and never has data races.
##   - A minInterval debounce batches rapid bursts (e.g. 100 LID mappings from
##     an offline batch) into one write instead of 100 writes.
##   - `flush(true)` on disconnect forces all dirty stores to disk so the next
##     session can reload cleanly; `startKeepAlive` flushes periodically.

import std/[tables, times, os]
{.push warning[Deprecated]: off.}
import std/threadpool
{.pop.}

type
  StoreSnapshot* = tuple[path: string, content: string]
  StoreSerializer* = proc(): string {.gcsafe.}
  StoreMultiSerializer* = proc(): seq[StoreSnapshot] {.gcsafe.}

  StoreEntry = object
    name*: string
    path*: string
    serializer*: StoreSerializer
    multiSerializer*: StoreMultiSerializer  ## emits only dirty shard snapshots
    dirty*: bool
    lastFlush*: float

  StoreFlusher* = ref object
    entries*: Table[string, StoreEntry]
    order*: seq[string]
    minInterval*: float      ## seconds between writes to the same store
    writeActive*: bool
    writeFv*: FlowVar[bool]
    writes*: int             ## total background write batches

proc writeStoreSnapshots(snaps: seq[StoreSnapshot]): bool {.gcsafe.} =
  for s in snaps:
    try:
      let dir = s.path.parentDir()
      if dir.len > 0: createDir(dir)
      # Atomic write: temp file + rename so a crash never leaves a half-written file.
      let tmp = s.path & ".tmp"
      writeFile(tmp, s.content)
      moveFile(tmp, s.path)
    except CatchableError as e:
      stderr.writeLine("warn: store write failed for " & s.path & ": " & e.msg)
  true

proc newStoreFlusher*(minInterval: float = 2.0): StoreFlusher =
  StoreFlusher(entries: initTable[string, StoreEntry](), order: @[],
               minInterval: minInterval, writes: 0)

proc registerStore*(f: StoreFlusher, name, path: string,
                    serializer: StoreSerializer) =
  f.entries[name] = StoreEntry(name: name, path: path, serializer: serializer,
                               dirty: false, lastFlush: 0)
  if name notin f.order:
    f.order.add(name)

proc registerMultiStore*(f: StoreFlusher, name: string,
                         serializer: StoreMultiSerializer) =
  ## Register a sharded store that emits multiple (path, content) snapshots.
  f.entries[name] = StoreEntry(name: name, serializer: nil,
                               multiSerializer: serializer,
                               dirty: false, lastFlush: 0)
  if name notin f.order:
    f.order.add(name)

proc markStoreDirty*(f: StoreFlusher, name: string) =
  if name in f.entries:
    f.entries[name].dirty = true

proc flushStores*(f: StoreFlusher, force: bool = false): int =
  ## Serialize dirty stores on the event loop and dispatch one background
  ## writer thread. Returns number of stores scheduled.
  if f.writeActive:
    try: discard ^f.writeFv
    except CatchableError: discard
    f.writeActive = false
  let now = epochTime()
  var snaps: seq[StoreSnapshot] = @[]
  for name in f.order:
    var e = f.entries[name]
    if not e.dirty: continue
    if not force and (now - e.lastFlush) < f.minInterval: continue
    if e.multiSerializer != nil:
      for s in e.multiSerializer():
        snaps.add(s)
    else:
      snaps.add((e.path, e.serializer()))
    e.dirty = false
    e.lastFlush = now
    f.entries[name] = e
  if snaps.len > 0:
    f.writeFv = spawn writeStoreSnapshots(snaps)
    f.writeActive = true
    inc f.writes
  result = snaps.len

proc flushStoresSync*(f: StoreFlusher) =
  ## On disconnect: wait for any in-flight write and force all dirty stores.
  if f.writeActive:
    try: discard ^f.writeFv
    except CatchableError: discard
    f.writeActive = false
  discard f.flushStores(force = true)
  if f.writeActive:
    try: discard ^f.writeFv
    except CatchableError: discard
    f.writeActive = false
