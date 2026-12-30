## LID (Linked Identity) mapping store
##
## Implements bidirectional PN<->LID mapping.
##
## Mapping record: { pnJid: "123@s.whatsapp.net", lidJid: "456@lid", verified }
## Example usync result that feeds it:
##   <user jid="123@s.whatsapp.net"><lid val="456@lid"/></user>
## Learning sources: "usync", "migration-sync-latest", "migration-sync-old"
##   - LID change notifications via GraphQL xwa2_notify_lid_change with {old, new} LID values
##   - Lid11MigrationLifecycle WAM event (code 6154) for tracking migration state
##
## Server notifications:
##   - type="lid-pn-mapping": Contains <mapping pn="..." lid="..."/> children
##   - usync responses: Carry LID data in <user jid="..."><lid>...</lid></user> nodes
##   - LID change: notification_template with subtype "change_lid"

import std/[tables, json, os, strutils, times, options]
import ../protocol/wa_binary
import coalesced_store, sharded_kv

type
  ## Learning source for how a mapping was discovered
  ## Mapping key/value format
  LidLearningSource* = enum
    llsUsync = "usync"                          ## Learned from usync server query
    llsMigrationSyncLatest = "migration-sync-latest"  ## Latest mapping from primary device migration
    llsMigrationSyncOld = "migration-sync-old"  ## Older mapping during migration
    llsServerNotification = "server-notification"  ## From lid-pn-mapping notification
    llsUnknown = "unknown"

  LidMappingEntry* = object
    pnJid*: string           ## Phone number JID (user@s.whatsapp.net)
    lidJid*: string          ## LID JID (user@lid)
    latestLidJid*: string    ## Latest LID if different from primary
    timestamp*: int64        ## When this mapping was learned
    verified*: bool          ## Whether verified from server
    learningSource*: LidLearningSource  ## How this mapping was discovered

  LidMappingStore* = ref object
    ## Bidirectional LID ↔ PN mapping store
    ## Primary migration cache: PN -> LID, LID -> PN, full entries
    pnToLid*: Table[string, string]   ## PN JID -> LID JID
    lidToPn*: Table[string, string]   ## LID JID -> PN JID
    entries*: Table[string, LidMappingEntry]  ## Full entries keyed by PN (hot cache)
    entryKv*: ShardedKv                       ## Sharded persistence of entries
    dirtyPns*: Table[string, bool]            ## PNs whose entry changed since last flush
    metaDirty*: bool                          ## Migration metadata changed
    storePath*: string
    dirty*: bool
    flusher*: StoreFlusher
    ## Migration state (Lid11MigrationLifecycle event)
    primaryMigrationTsSec*: int64     ## getPrimaryMigrationTsSec()
    isSyncdLidSession*: bool          ## Whether this is a synced LID session

proc newLidMappingStore*(storePath: string): LidMappingStore =
  result = LidMappingStore(
    pnToLid: initTable[string, string](),
    lidToPn: initTable[string, string](),
    entries: initTable[string, LidMappingEntry](),
    dirtyPns: initTable[string, bool](),
    storePath: storePath,
    dirty: false,
    primaryMigrationTsSec: 0,
    isSyncdLidSession: false,
  )
  result.entryKv = newShardedKv(storePath / "lid_entries")

proc metaFilePath(store: LidMappingStore): string =
  store.storePath / "lid_meta.json"

proc markEntryDirty*(store: LidMappingStore, pn: string) =
  store.dirtyPns[pn] = true
  store.dirty = true

proc serializeEntry(e: LidMappingEntry): string =
  $(%*{
    "pnJid": e.pnJid, "lidJid": e.lidJid, "latestLidJid": e.latestLidJid,
    "timestamp": e.timestamp, "verified": e.verified,
    "learningSource": $e.learningSource,
  })

proc deserializeEntry(pn: string, data: JsonNode): LidMappingEntry =
  result = LidMappingEntry(
    pnJid: (if data.hasKey("pnJid"): data["pnJid"].getStr else: pn),
    lidJid: data["lidJid"].getStr,
    latestLidJid: (if data.hasKey("latestLidJid"): data["latestLidJid"].getStr else: ""),
    timestamp: (if data.hasKey("timestamp"): data["timestamp"].getBiggestInt else: 0'i64),
    verified: (if data.hasKey("verified"): data["verified"].getBool else: false),
    learningSource: llsUnknown,
  )
  if data.hasKey("learningSource"):
    try: result.learningSource = parseEnum[LidLearningSource](data["learningSource"].getStr)
    except ValueError: discard

proc addMapping*(store: LidMappingStore, pnJid: string, lidJid: string,
                  verified: bool = false,
                  learningSource: LidLearningSource = llsUnknown,
                  latestLidJid: string = "") =
  ## Add or update a PN ↔ LID mapping
  let normalizedPN = if "@" notin pnJid: pnJid & "@" & ServerWhatsApp else: pnJid
  let normalizedLID = if "@" notin lidJid: lidJid & "@" & ServerLid else: lidJid

  store.pnToLid[normalizedPN] = normalizedLID
  store.lidToPn[normalizedLID] = normalizedPN

  # If there's a latest LID (different from primary), map that too
  if latestLidJid.len > 0:
    let normalizedLatest = if "@" notin latestLidJid: latestLidJid & "@" & ServerLid else: latestLidJid
    store.lidToPn[normalizedLatest] = normalizedPN

  store.entries[normalizedPN] = LidMappingEntry(
    pnJid: normalizedPN,
    lidJid: normalizedLID,
    latestLidJid: latestLidJid,
    timestamp: epochTime().int64,
    verified: verified,
    learningSource: learningSource,
  )
  store.markEntryDirty(normalizedPN)

proc getLidForPN*(store: LidMappingStore, pnJid: string): Option[string] =
  ## Resolve PN JID to LID JID: getLidForPn("123@s.whatsapp.net") -> some("456@lid")
  let normalized = if "@" notin pnJid: pnJid & "@" & ServerWhatsApp else: pnJid
  if normalized in store.pnToLid:
    return some(store.pnToLid[normalized])
  return none(string)

proc getPNForLid*(store: LidMappingStore, lidJid: string): Option[string] =
  ## Resolve LID JID to PN JID
  let normalized = if "@" notin lidJid: lidJid & "@" & ServerLid else: lidJid
  if normalized in store.lidToPn:
    return some(store.lidToPn[normalized])
  return none(string)

proc resolveJid*(store: LidMappingStore, jid: string): string =
  ## Resolve a JID to its preferred form (PN if available, otherwise as-is)
  if "@" & ServerLid in jid:
    let pn = store.getPNForLid(jid)
    if pn.isSome:
      return pn.get
  return jid

proc resolveToLid*(store: LidMappingStore, jid: string): string =
  ## Resolve a JID to LID form if available
  if "@" & ServerWhatsApp in jid:
    let lid = store.getLidForPN(jid)
    if lid.isSome:
      return lid.get
  return jid

proc hasMapping*(store: LidMappingStore, jid: string): bool =
  ## Check if we have a mapping for this JID (in either direction)
  if "@" & ServerLid in jid:
    return jid in store.lidToPn
  else:
    let normalized = if "@" notin jid: jid & "@" & ServerWhatsApp else: jid
    return normalized in store.pnToLid

proc getAllPnLidMappings*(store: LidMappingStore): seq[LidMappingEntry] =
  ## Return all mappings.
  ## Returns entries with {primaryProvidedPn, primaryProvidedLid, primaryProvidedLatestLid}
  result = @[]
  for _, entry in store.entries:
    result.add(entry)

proc getPrimaryMigrationTsSec*(store: LidMappingStore): int64 =
  ## Get timestamp of primary migration - mirrors getPrimaryMigrationTsSec()
  store.primaryMigrationTsSec

proc processLidPnMappingNode*(store: LidMappingStore, node: WaBinaryNode) =
  ## Process a lid-pn-mapping notification from the server.
  ## Server sends these as notifications with type "lid-pn-mapping"
  ## containing <mapping pn="..." lid="..."/> children.
  for child in node.children:
    if child.tag == "mapping":
      let pn = child.attrs.getOrDefault("pn")
      let lid = child.attrs.getOrDefault("lid")
      if pn.len > 0 and lid.len > 0:
        let pnJid = if "@" notin pn: pn & "@" & ServerWhatsApp else: pn
        let lidJid = if "@" notin lid: lid & "@" & ServerLid else: lid
        store.addMapping(pnJid, lidJid, verified = true,
                          learningSource = llsServerNotification)

proc processLidChangeNotification*(store: LidMappingStore, oldLid: string, newLid: string) =
  ## Process a LID change notification (type="lid_change" / contact id change).
  ## Updates the mapping to point to the new LID while preserving the old one.
  let normalizedOld = if "@" notin oldLid: oldLid & "@" & ServerLid else: oldLid
  let normalizedNew = if "@" notin newLid: newLid & "@" & ServerLid else: newLid

  # Find the PN for the old LID
  if normalizedOld in store.lidToPn:
    let pnJid = store.lidToPn[normalizedOld]
    # Update mapping: new LID becomes primary, old preserved as reverse lookup
    store.pnToLid[pnJid] = normalizedNew
    store.lidToPn[normalizedNew] = pnJid
    # Keep old LID reverse mapping too
    store.lidToPn[normalizedOld] = pnJid

    if pnJid in store.entries:
      store.entries[pnJid].latestLidJid = normalizedNew
      store.entries[pnJid].lidJid = normalizedNew
      store.entries[pnJid].timestamp = epochTime().int64
      store.markEntryDirty(pnJid)

proc processUsyncResult*(store: LidMappingStore, node: WaBinaryNode) =
  ## Process a usync result that may contain LID mappings.
  ## usync responses contain lid-pn pairs in the user list.
  ## The LID is in <lid val="12345@lid"> attribute, NOT text content.
  ## Structure: iq > usync > list > user[jid=X] > lid[val=Y@lid]
  for child in node.children:
    if child.tag == "usync":
      # Recurse into usync wrapper
      store.processUsyncResult(child)
    elif child.tag == "list":
      for userNode in child.children:
        if userNode.tag == "user":
          let jid = userNode.attrs.getOrDefault("jid")
          for dataNode in userNode.children:
            if dataNode.tag == "lid":
              # LID can be in "val" attribute OR text content
              var lidVal = dataNode.attrs.getOrDefault("val")
              if lidVal.len == 0:
                lidVal = dataNode.textContent
              if lidVal.len > 0 and jid.len > 0:
                # lidVal may already include @lid or just be the user part
                let fullLid = if "@" in lidVal: lidVal else: lidVal & "@" & ServerLid
                store.addMapping(jid, fullLid,
                                  verified = true, learningSource = llsUsync)

proc processMigrationSync*(store: LidMappingStore, mappings: seq[tuple[pn: string, lid: string]],
                            isLatest: bool = true, migrationTs: int64 = 0) =
  ## Process migration sync mappings from primary device.
  ## Learning source: "migration-sync-latest" or "migration-sync-old".
  let source = if isLatest: llsMigrationSyncLatest else: llsMigrationSyncOld
  for m in mappings:
    store.addMapping(m.pn, m.lid, verified = true, learningSource = source)
  if migrationTs > 0:
    store.primaryMigrationTsSec = migrationTs
    store.metaDirty = true
    store.dirty = true

proc flushDirty*(store: LidMappingStore): seq[StoreSnapshot] =
  ## Push only changed entries into the sharded KV and emit dirty shard snapshots.
  for pn in store.dirtyPns.keys:
    if pn in store.entries:
      store.entryKv.put(pn, serializeEntry(store.entries[pn]))
    else:
      store.entryKv.del(pn)
  store.dirtyPns.clear()
  store.dirty = false
  result = store.entryKv.snapshots()
  if store.metaDirty or result.len > 0:
    var meta = newJObject()
    meta["primaryMigrationTsSec"] = %store.primaryMigrationTsSec
    meta["isSyncdLidSession"] = %store.isSyncdLidSession
    result.add((store.metaFilePath, $meta))
    store.metaDirty = false

proc load*(store: LidMappingStore): bool =
  ## Load sharded entries + migration metadata (also migrates legacy lid_mappings.json).
  var loaded = store.entryKv.load()
  if fileExists(store.metaFilePath):
    try:
      let meta = parseJson(readFile(store.metaFilePath))
      if meta.hasKey("primaryMigrationTsSec"):
        store.primaryMigrationTsSec = meta["primaryMigrationTsSec"].getBiggestInt
      if meta.hasKey("isSyncdLidSession"):
        store.isSyncdLidSession = meta["isSyncdLidSession"].getBool
      loaded = true
    except CatchableError: discard

  # One-time migration from legacy single-file lid_mappings.json
  let legacy = store.storePath / "lid_mappings.json"
  if fileExists(legacy):
    try:
      let jsonData = parseJson(readFile(legacy))
      let entriesNode = if jsonData.hasKey("entries"): jsonData["entries"] else: jsonData
      for pn, data in entriesNode:
        store.entryKv.put(pn, serializeEntry(deserializeEntry(pn, data)))
      if jsonData.hasKey("primaryMigrationTsSec"):
        store.primaryMigrationTsSec = jsonData["primaryMigrationTsSec"].getBiggestInt
      if jsonData.hasKey("isSyncdLidSession"):
        store.isSyncdLidSession = jsonData["isSyncdLidSession"].getBool
      discard store.entryKv.flushSync()
      removeFile(legacy)
      loaded = true
    except CatchableError: discard

  for pn, val in store.entryKv.values:
    let entry = deserializeEntry(pn, parseJson(val))
    store.entries[pn] = entry
    store.pnToLid[entry.pnJid] = entry.lidJid
    store.lidToPn[entry.lidJid] = entry.pnJid
    if entry.latestLidJid.len > 0 and entry.latestLidJid != entry.lidJid:
      store.lidToPn[entry.latestLidJid] = entry.pnJid
  store.dirtyPns.clear()
  store.metaDirty = false
  store.dirty = false
  loaded

proc count*(store: LidMappingStore): int =
  store.entries.len

proc clear*(store: LidMappingStore) =
  store.pnToLid.clear()
  store.lidToPn.clear()
  store.entries.clear()
  store.entryKv.clear()
  store.dirtyPns.clear()
  store.metaDirty = true
  store.dirty = true

proc saveNow*(store: LidMappingStore) =
  for s in store.flushDirty():
    createDir(s.path.parentDir())
    let tmp = s.path & ".tmp"
    writeFile(tmp, s.content)
    moveFile(tmp, s.path)

proc save*(store: LidMappingStore) =
  if store.flusher != nil:
    store.flusher.markStoreDirty("lid")
  else:
    store.saveNow()
