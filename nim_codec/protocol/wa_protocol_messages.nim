## Protocol message decoding: protocolMessage (revoke/edit/ephemeral),
## App State Sync key share (Message.appStateSyncKeyShare), SyncdPatch/SyncdSnapshot
## (w:sync:app:state), and history sync notification blobs.
## All field numbers are compile-time validated against the protobuf schema.
## Example: Message.appStateSyncKeyShare(21) = { keys(1): [ AppStateSyncKey {
##   keyId(1)={ keyId(1)=6 bytes }, keyData(2)={ ... } } ] }

import std/times
import wa_proto, wa_proto_schema, wa_app_state, wa_history_sync

export wa_proto, wa_proto_schema, wa_app_state, wa_history_sync

const
  MsgProtocolMessage* = protoField("Message", "protocolMessage")

  # Message.ProtocolMessage.Type enum
  PmTypeRevoke* = 0'u64
  PmTypeEphemeralSetting* = 3'u64
  PmTypeHistorySyncNotification* = 5'u64
  PmTypeAppStateSyncKeyShare* = 6'u64
  PmTypeAppStateSyncKeyRequest* = 7'u64
  PmTypeMessageEdit* = 14'u64
  PmTypePeerDataOperationRequest* = 16'u64
  PmTypeLidMigrationMappingSync* = 22'u64

  # Message.ProtocolMessage fields
  PmKey* = protoField("Message.ProtocolMessage", "key")
  PmType* = protoField("Message.ProtocolMessage", "type")
  PmEditedMessage* = protoField("Message.ProtocolMessage", "editedMessage")
  PmTimestampMs* = protoField("Message.ProtocolMessage", "timestampMs")
  PmHistorySyncNotification* = protoField("Message.ProtocolMessage", "historySyncNotification")
  PmAppStateSyncKeyShare* = protoField("Message.ProtocolMessage", "appStateSyncKeyShare")
  PmAppStateSyncKeyRequest* = protoField("Message.ProtocolMessage", "appStateSyncKeyRequest")
  PmDisappearingMode* = protoField("Message.ProtocolMessage", "disappearingMode")
  PmPeerDataOperationRequest* = protoField("Message.ProtocolMessage", "peerDataOperationRequestMessage")

type
  ProtocolMessageKind* = enum
    pmUnknown, pmRevoke, pmEdit, pmAppStateSyncKeyShare,
    pmAppStateSyncKeyRequest, pmHistorySyncNotification,
    pmEphemeralSetting, pmPeerDataOperationRequest

  DecodedProtocolMessage* = object
    kind*: ProtocolMessageKind
    key*: ProtoMessage
    typeId*: uint64
    editedMessage*: ProtoMessage
    timestampMs*: uint64
    ephemeralExpiration*: uint64
    payload*: ProtoMessage   ## key-share / history-sync / PDO sub-message

  AppStateSyncKey* = object
    keyId*: seq[byte]
    keyData*: seq[byte]
    fingerprint*: seq[byte]
    timestamp*: uint64
    expanded*: AppStateKeys

  SyncdMutation* = object
    operation*: uint64         # 0 = SET, 1 = REMOVE
    indexMac*: seq[byte]
    valueBlob*: seq[byte]
    keyId*: seq[byte]

  SyncdPatch* = object
    version*: uint64
    mutations*: seq[SyncdMutation]
    snapshotMac*: seq[byte]
    patchMac*: seq[byte]
    keyId*: seq[byte]
    exitCode*: uint64

  SyncdSnapshot* = object
    version*: uint64
    records*: seq[SyncdMutation]
    mac*: seq[byte]
    keyId*: seq[byte]

  SyncActionData* = object
    index*: seq[byte]        ## JSON index parts, e.g. ["pin","123@s.whatsapp.net"]
    value*: ProtoMessage     ## SyncActionValue
    version*: uint64


proc decodeProtocolMessage*(msg: ProtoMessage): DecodedProtocolMessage =
  ## Decode a Message.protocolMessage (field 12) into a typed summary.
  result.kind = pmUnknown
  if msg == nil or not msg.hasField(MsgProtocolMessage):
    return
  let pm = msg.getMessage(MsgProtocolMessage)
  if pm.hasField(PmKey): result.key = pm.getMessage(PmKey)
  if pm.hasField(PmType): result.typeId = pm.getVarint(PmType)
  if pm.hasField(PmEditedMessage): result.editedMessage = pm.getMessage(PmEditedMessage)
  if pm.hasField(PmTimestampMs): result.timestampMs = pm.getVarint(PmTimestampMs)
  if pm.hasField(protoField("Message.ProtocolMessage", "ephemeralExpiration")):
    result.ephemeralExpiration = pm.getVarint(protoField("Message.ProtocolMessage", "ephemeralExpiration"))
  case result.typeId
  of PmTypeRevoke: result.kind = pmRevoke
  of PmTypeMessageEdit: result.kind = pmEdit
  of PmTypeAppStateSyncKeyShare:
    result.kind = pmAppStateSyncKeyShare
    result.payload = pm.getMessage(PmAppStateSyncKeyShare)
  of PmTypeAppStateSyncKeyRequest:
    result.kind = pmAppStateSyncKeyRequest
    result.payload = pm.getMessage(PmAppStateSyncKeyRequest)
  of PmTypeHistorySyncNotification:
    result.kind = pmHistorySyncNotification
    result.payload = pm.getMessage(PmHistorySyncNotification)
  of PmTypeEphemeralSetting: result.kind = pmEphemeralSetting
  of PmTypePeerDataOperationRequest:
    result.kind = pmPeerDataOperationRequest
    result.payload = pm.getMessage(PmPeerDataOperationRequest)
  else: discard

proc buildRevokeMessage*(remoteJid: string, fromMe: bool, targetMsgId: string,
                         participant: string = ""): ProtoMessage =
  ## Build Message { protocolMessage { key, type: REVOKE } }.
  let pm = newProtoMessage()
  pm.addMessage(PmKey, buildMessageKey(remoteJid, fromMe, targetMsgId, participant))
  pm.addVarint(PmType, PmTypeRevoke)
  result = newProtoMessage()
  result.addMessage(MsgProtocolMessage, pm)

proc buildEditMessage*(remoteJid: string, fromMe: bool, targetMsgId: string,
                       newContent: ProtoMessage,
                       timestampMs: uint64 = 0): ProtoMessage =
  ## Build Message { protocolMessage { key, editedMessage, timestampMs, type: MESSAGE_EDIT } }.
  let pm = newProtoMessage()
  pm.addMessage(PmKey, buildMessageKey(remoteJid, fromMe, targetMsgId))
  pm.addMessage(PmEditedMessage, newContent)
  pm.addVarint(PmTimestampMs, if timestampMs > 0: timestampMs else: uint64(epochTime().int64 * 1000))
  pm.addVarint(PmType, PmTypeMessageEdit)
  result = newProtoMessage()
  result.addMessage(MsgProtocolMessage, pm)

proc buildAppStateSyncKeyRequest*(keyIds: seq[seq[byte]]): ProtoMessage =
  ## Build Message { protocolMessage { appStateSyncKeyRequest { keyIds }, type } }.
  let req = newProtoMessage()
  for kid in keyIds:
    let idMsg = newProtoMessage()
    idMsg.addBytes(protoField("Message.AppStateSyncKeyId", "keyId"), kid)
    req.addMessage(protoField("Message.AppStateSyncKeyRequest", "keyIds"), idMsg)
  let pm = newProtoMessage()
  pm.addMessage(PmAppStateSyncKeyRequest, req)
  pm.addVarint(PmType, PmTypeAppStateSyncKeyRequest)
  result = newProtoMessage()
  result.addMessage(MsgProtocolMessage, pm)

proc decodeAppStateSyncKeyShare*(share: ProtoMessage): seq[AppStateSyncKey] =
  ## Parse AppStateSyncKeyShare.keys into expanded AppStateKeys.
  result = @[]
  if share == nil: return
  for f in share.fields:
    if f.fieldNumber != protoField("Message.AppStateSyncKeyShare", "keys"): continue
    let item = wa_proto.decode(f.bytesVal)
    var key: AppStateSyncKey
    if item.hasField(protoField("Message.AppStateSyncKey", "keyId")):
      key.keyId = item.getMessage(protoField("Message.AppStateSyncKey", "keyId")).getBytes(
        protoField("Message.AppStateSyncKeyId", "keyId"))
    if item.hasField(protoField("Message.AppStateSyncKey", "keyData")):
      let kd = item.getMessage(protoField("Message.AppStateSyncKey", "keyData"))
      key.keyData = kd.getBytes(protoField("Message.AppStateSyncKeyData", "keyData"))
      key.fingerprint = kd.getBytes(protoField("Message.AppStateSyncKeyData", "fingerprint"))
      key.timestamp = kd.getVarint(protoField("Message.AppStateSyncKeyData", "timestamp"))
      if key.keyData.len > 0:
        key.expanded = expandAppStateKeys(key.keyData)
    result.add(key)

proc decodeSyncdPatch*(patch: ProtoMessage): SyncdPatch =
  ## Parse a SyncdPatch (collection delta) from an app-state sync result.
  result = SyncdPatch()
  if patch == nil: return
  if patch.hasField(protoField("SyncdPatch", "version")):
    result.version = patch.getVarint(protoField("SyncdPatch", "version"))
  if patch.hasField(protoField("SyncdPatch", "snapshotMac")):
    result.snapshotMac = patch.getBytes(protoField("SyncdPatch", "snapshotMac"))
  if patch.hasField(protoField("SyncdPatch", "patchMac")):
    result.patchMac = patch.getBytes(protoField("SyncdPatch", "patchMac"))
  if patch.hasField(protoField("SyncdPatch", "keyId")):
    result.keyId = patch.getMessage(protoField("SyncdPatch", "keyId")).getBytes(
      protoField("Message.AppStateSyncKeyId", "keyId"))
  if patch.hasField(protoField("SyncdPatch", "exitCode")):
    result.exitCode = patch.getVarint(protoField("SyncdPatch", "exitCode"))
  for f in patch.fields:
    if f.fieldNumber != protoField("SyncdPatch", "mutations"): continue
    let mut = wa_proto.decode(f.bytesVal)
    var sm: SyncdMutation
    if mut.hasField(protoField("SyncdMutation", "operation")):
      sm.operation = mut.getVarint(protoField("SyncdMutation", "operation"))
    if mut.hasField(protoField("SyncdMutation", "record")):
      let rec = mut.getMessage(protoField("SyncdMutation", "record"))
      if rec.hasField(protoField("SyncdRecord", "index")):
        sm.indexMac = rec.getMessage(protoField("SyncdRecord", "index")).getBytes(
          protoField("SyncdIndex", "blob"))
      if rec.hasField(protoField("SyncdRecord", "value")):
        sm.valueBlob = rec.getMessage(protoField("SyncdRecord", "value")).getBytes(
          protoField("SyncdValue", "blob"))
      if rec.hasField(protoField("SyncdRecord", "keyId")):
        sm.keyId = rec.getMessage(protoField("SyncdRecord", "keyId")).getBytes(
          protoField("Message.AppStateSyncKeyId", "keyId"))
    result.mutations.add(sm)

proc verifyPatchMac*(patch: SyncdPatch, collectionName: string,
                     key: openArray[byte]): bool =
  ## Verify a SyncdPatch's patchMac: HMAC-SHA256(patchMacKey,
  ## snapshotMac || valueMacTail || version64 || name).
  if patch.patchMac.len == 0: return false
  var blobs: seq[seq[byte]] = @[]
  for m in patch.mutations:
    if m.valueBlob.len > 0:
      blobs.add(m.valueBlob)
  let expected = generatePatchMac(patch.snapshotMac, blobs, collectionName,
                                  patch.version, key)
  expected == patch.patchMac

proc decodeSyncdSnapshot*(snapshot: ProtoMessage): SyncdSnapshot =
  ## Parse a SyncdSnapshot (full collection state) from an app-state sync result.
  result = SyncdSnapshot()
  if snapshot == nil: return
  if snapshot.hasField(protoField("SyncdSnapshot", "version")):
    result.version = snapshot.getMessage(protoField("SyncdSnapshot", "version")).getVarint(
      protoField("SyncdVersion", "version"))
  if snapshot.hasField(protoField("SyncdSnapshot", "mac")):
    result.mac = snapshot.getBytes(protoField("SyncdSnapshot", "mac"))
  if snapshot.hasField(protoField("SyncdSnapshot", "keyId")):
    result.keyId = snapshot.getMessage(protoField("SyncdSnapshot", "keyId")).getBytes(
      protoField("Message.AppStateSyncKeyId", "keyId"))
  for f in snapshot.fields:
    if f.fieldNumber != protoField("SyncdSnapshot", "records"): continue
    let rec = wa_proto.decode(f.bytesVal)
    var sm: SyncdMutation
    sm.operation = 0'u64  # snapshot records are always SET
    if rec.hasField(protoField("SyncdRecord", "index")):
      sm.indexMac = rec.getMessage(protoField("SyncdRecord", "index")).getBytes(
        protoField("SyncdIndex", "blob"))
    if rec.hasField(protoField("SyncdRecord", "value")):
      sm.valueBlob = rec.getMessage(protoField("SyncdRecord", "value")).getBytes(
        protoField("SyncdValue", "blob"))
    if rec.hasField(protoField("SyncdRecord", "keyId")):
      sm.keyId = rec.getMessage(protoField("SyncdRecord", "keyId")).getBytes(
        protoField("Message.AppStateSyncKeyId", "keyId"))
    result.records.add(sm)

proc decodeSyncActionData*(data: openArray[byte]): SyncActionData =
  ## Parse decrypted SyncActionData { index(1), value(2), padding(3), version(4) }.
  result = SyncActionData()
  let msg = wa_proto.decode(data)
  if msg.hasField(protoField("SyncActionData", "index")):
    result.index = msg.getBytes(protoField("SyncActionData", "index"))
  if msg.hasField(protoField("SyncActionData", "value")):
    result.value = msg.getMessage(protoField("SyncActionData", "value"))
  if msg.hasField(protoField("SyncActionData", "version")):
    result.version = msg.getVarint(protoField("SyncActionData", "version"))
