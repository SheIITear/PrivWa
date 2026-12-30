## History sync decoding.
##
##   <notification type="md_history_sync">
##     <history_sync .../>  (HistorySyncNotification proto)
##   </notification>
##   HistorySync {
##     syncType(1), conversations(2), statusV3Messages(3), chunkOrder(5),
##     progress(6), pushnames(7), callLogRecords(13),
##     phoneNumberToLidMappings(15), inlineContacts(20)
##   }
##
## All field numbers are compile-time validated against the protobuf schema.

import wa_proto, wa_proto_schema, wa_media

type
  HistorySyncNotification* = object
    fileSha256*: seq[byte]
    fileLength*: uint64
    mediaKey*: seq[byte]
    fileEncSha256*: seq[byte]
    directPath*: string
    syncType*: uint64
    chunkOrder*: uint64
    originalMessageId*: string
    inlinePayload*: seq[byte]  ## initialHistBootstrapInlinePayload (field 11)

  HistorySyncMessage* = object
    keyRemoteJid*: string
    keyFromMe*: bool
    keyId*: string
    keyParticipant*: string
    messageTimestamp*: uint64
    pushName*: string
    message*: ProtoMessage       ## Message protobuf payload
    msgOrderId*: uint64

  HistorySyncConversation* = object
    id*: string
    name*: string
    displayName*: string
    pnJid*: string
    lidJid*: string
    username*: string
    unreadCount*: uint64
    archived*: bool
    readOnly*: bool
    markedAsUnread*: bool
    pinned*: uint64
    muteEndTime*: uint64
    ephemeralExpiration*: uint64
    lastMsgTimestamp*: uint64
    messages*: seq[HistorySyncMessage]

  HistoryPushname* = object
    id*: string
    pushname*: string

  HistoryInlineContact* = object
    pnJid*: string
    lidJid*: string
    fullName*: string
    firstName*: string
    username*: string

  HistoryCallLog* = object
    callId*: string
    callResult*: uint64
    duration*: uint64
    startTime*: uint64
    isIncoming*: bool
    isVideo*: bool
    groupJid*: string
    participants*: seq[string]

  HistorySyncChunk* = object
    syncType*: uint64
    chunkOrder*: uint64
    progress*: uint64
    conversations*: seq[HistorySyncConversation]
    pushnames*: seq[HistoryPushname]
    inlineContacts*: seq[HistoryInlineContact]
    statusMessages*: seq[HistorySyncMessage]
    callLogs*: seq[HistoryCallLog]
    lidMappings*: seq[tuple[pnJid: string, lidJid: string]]

proc decodeHistorySyncNotification*(n: ProtoMessage): HistorySyncNotification =
  ## Parse HistorySyncNotification (used with wa_media.decryptMedia).
  result = HistorySyncNotification()
  if n == nil: return
  result.fileSha256 = n.getBytes(protoField("Message.HistorySyncNotification", "fileSha256"))
  result.fileLength = n.getVarint(protoField("Message.HistorySyncNotification", "fileLength"))
  result.mediaKey = n.getBytes(protoField("Message.HistorySyncNotification", "mediaKey"))
  result.fileEncSha256 = n.getBytes(protoField("Message.HistorySyncNotification", "fileEncSha256"))
  result.directPath = n.getString(protoField("Message.HistorySyncNotification", "directPath"))
  result.syncType = n.getVarint(protoField("Message.HistorySyncNotification", "syncType"))
  result.chunkOrder = n.getVarint(protoField("Message.HistorySyncNotification", "chunkOrder"))
  result.originalMessageId = n.getString(protoField("Message.HistorySyncNotification", "originalMessageId"))
  result.inlinePayload = n.getBytes(protoField("Message.HistorySyncNotification", "initialHistBootstrapInlinePayload"))

proc decryptHistorySyncBlob*(encData: openArray[byte], n: HistorySyncNotification): seq[byte] =
  ## Decrypt an encrypted history-sync blob using its mediaKey (mtMsgHistory).
  decryptMedia(encData, mtMsgHistory, n.mediaKey, @[])

proc parseWebMessageInfo*(wmi: ProtoMessage): HistorySyncMessage =
  ## Parse a WebMessageInfo into a flat HistorySyncMessage.
  result = HistorySyncMessage()
  if wmi == nil: return
  if wmi.hasField(protoField("WebMessageInfo", "key")):
    let key = wmi.getMessage(protoField("WebMessageInfo", "key"))
    result.keyRemoteJid = key.getString(MsgKeyRemoteJid)
    result.keyFromMe = key.getVarint(MsgKeyFromMe) != 0
    result.keyId = key.getString(MsgKeyId)
    result.keyParticipant = key.getString(MsgKeyParticipant)
  if wmi.hasField(protoField("WebMessageInfo", "message")):
    result.message = wmi.getMessage(protoField("WebMessageInfo", "message"))
  if wmi.hasField(protoField("WebMessageInfo", "messageTimestamp")):
    result.messageTimestamp = wmi.getVarint(protoField("WebMessageInfo", "messageTimestamp"))
  if wmi.hasField(protoField("WebMessageInfo", "pushName")):
    result.pushName = wmi.getString(protoField("WebMessageInfo", "pushName"))

proc parseHistorySyncMessage*(hsMsg: ProtoMessage): HistorySyncMessage =
  ## Parse HistorySyncMsg { message: WebMessageInfo, msgOrderId }.
  result = HistorySyncMessage()
  if hsMsg == nil: return
  if hsMsg.hasField(protoField("HistorySyncMsg", "msgOrderId")):
    result.msgOrderId = hsMsg.getVarint(protoField("HistorySyncMsg", "msgOrderId"))
  if not hsMsg.hasField(protoField("HistorySyncMsg", "message")): return
  result = parseWebMessageInfo(hsMsg.getMessage(protoField("HistorySyncMsg", "message")))
  if hsMsg.hasField(protoField("HistorySyncMsg", "msgOrderId")):
    result.msgOrderId = hsMsg.getVarint(protoField("HistorySyncMsg", "msgOrderId"))

proc parsePushname*(m: ProtoMessage): HistoryPushname =
  HistoryPushname(
    id: m.getString(protoField("Pushname", "id")),
    pushname: m.getString(protoField("Pushname", "pushname")),
  )

proc parseInlineContact*(m: ProtoMessage): HistoryInlineContact =
  HistoryInlineContact(
    pnJid: m.getString(protoField("InlineContact", "pnJid")),
    lidJid: m.getString(protoField("InlineContact", "lidJid")),
    fullName: m.getString(protoField("InlineContact", "fullName")),
    firstName: m.getString(protoField("InlineContact", "firstName")),
    username: m.getString(protoField("InlineContact", "username")),
  )

proc parseCallLogRecord*(m: ProtoMessage): HistoryCallLog =
  result = HistoryCallLog()
  result.callResult = m.getVarint(protoField("CallLogRecord", "callResult"))
  result.duration = m.getVarint(protoField("CallLogRecord", "duration"))
  result.startTime = m.getVarint(protoField("CallLogRecord", "startTime"))
  result.isIncoming = m.getVarint(protoField("CallLogRecord", "isIncoming")) != 0
  result.isVideo = m.getVarint(protoField("CallLogRecord", "isVideo")) != 0
  result.callId = m.getString(protoField("CallLogRecord", "callId"))
  result.groupJid = m.getString(protoField("CallLogRecord", "groupJid"))
  for f in m.fields:
    if f.fieldNumber == protoField("CallLogRecord", "participants"):
      let p = wa_proto.decode(f.bytesVal)
      let jid = p.getString(protoField("CallLogRecord.ParticipantInfo", "userJid"))
      if jid.len > 0: result.participants.add(jid)

proc decodeHistorySync*(data: openArray[byte]): HistorySyncChunk =
  ## Decode a decrypted HistorySync blob into conversations, pushnames,
  ## inline contacts, status messages, call logs and LID mappings.
  result = HistorySyncChunk()
  let root = wa_proto.decode(data)
  if root.hasField(protoField("HistorySync", "syncType")):
    result.syncType = root.getVarint(protoField("HistorySync", "syncType"))
  if root.hasField(protoField("HistorySync", "chunkOrder")):
    result.chunkOrder = root.getVarint(protoField("HistorySync", "chunkOrder"))
  if root.hasField(protoField("HistorySync", "progress")):
    result.progress = root.getVarint(protoField("HistorySync", "progress"))
  for f in root.fields:
    case f.fieldNumber
    of protoField("HistorySync", "conversations"):
      let conv = wa_proto.decode(f.bytesVal)
      var c: HistorySyncConversation
      c.id = conv.getString(protoField("Conversation", "id"))
      c.name = conv.getString(protoField("Conversation", "name"))
      c.displayName = conv.getString(protoField("Conversation", "displayName"))
      c.pnJid = conv.getString(protoField("Conversation", "pnJid"))
      c.lidJid = conv.getString(protoField("Conversation", "lidJid"))
      c.username = conv.getString(protoField("Conversation", "username"))
      if conv.hasField(protoField("Conversation", "unreadCount")):
        c.unreadCount = conv.getVarint(protoField("Conversation", "unreadCount"))
      if conv.hasField(protoField("Conversation", "archived")):
        c.archived = conv.getVarint(protoField("Conversation", "archived")) != 0
      if conv.hasField(protoField("Conversation", "readOnly")):
        c.readOnly = conv.getVarint(protoField("Conversation", "readOnly")) != 0
      if conv.hasField(protoField("Conversation", "markedAsUnread")):
        c.markedAsUnread = conv.getVarint(protoField("Conversation", "markedAsUnread")) != 0
      if conv.hasField(protoField("Conversation", "pinned")):
        c.pinned = conv.getVarint(protoField("Conversation", "pinned"))
      if conv.hasField(protoField("Conversation", "muteEndTime")):
        c.muteEndTime = conv.getVarint(protoField("Conversation", "muteEndTime"))
      if conv.hasField(protoField("Conversation", "ephemeralExpiration")):
        c.ephemeralExpiration = conv.getVarint(protoField("Conversation", "ephemeralExpiration"))
      if conv.hasField(protoField("Conversation", "lastMsgTimestamp")):
        c.lastMsgTimestamp = conv.getVarint(protoField("Conversation", "lastMsgTimestamp"))
      for mf in conv.fields:
        if mf.fieldNumber == protoField("Conversation", "messages"):
          c.messages.add(parseHistorySyncMessage(wa_proto.decode(mf.bytesVal)))
      result.conversations.add(c)
    of protoField("HistorySync", "pushnames"):
      let p = parsePushname(wa_proto.decode(f.bytesVal))
      if p.id.len > 0 and p.pushname.len > 0:
        result.pushnames.add(p)
    of protoField("HistorySync", "inlineContacts"):
      let ic = parseInlineContact(wa_proto.decode(f.bytesVal))
      if ic.pnJid.len > 0 or ic.lidJid.len > 0:
        result.inlineContacts.add(ic)
    of protoField("HistorySync", "statusV3Messages"):
      let sm = parseWebMessageInfo(wa_proto.decode(f.bytesVal))
      if sm.keyId.len > 0:
        result.statusMessages.add(sm)
    of protoField("HistorySync", "callLogRecords"):
      let cl = parseCallLogRecord(wa_proto.decode(f.bytesVal))
      if cl.callId.len > 0:
        result.callLogs.add(cl)
    of protoField("HistorySync", "phoneNumberToLidMappings"):
      let m = wa_proto.decode(f.bytesVal)
      let pn = m.getString(protoField("PhoneNumberToLIDMapping", "pnJid"))
      let lid = m.getString(protoField("PhoneNumberToLIDMapping", "lidJid"))
      if pn.len > 0 and lid.len > 0:
        result.lidMappings.add((pnJid: pn, lidJid: lid))
    else: discard
