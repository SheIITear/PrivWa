## Protobuf encoding/decoding for WhatsApp messages.
## Field numbers are compile-time validated against the schema
## (WhatsApp Version 2.3000.1060740457) via `wa_proto_schema.nim` so the
## client always follows the official proto and never diverges from it.

import std/[strutils, sequtils]
import wa_proto_schema
export wa_proto_schema

type
  ProtoFieldType* = enum
    pftVarint = 0
    pft64Bit = 1
    pftLenDelim = 2
    pft32Bit = 5

  ProtoField* = object
    fieldNumber*: int
    wireType*: ProtoFieldType
    varintVal*: uint64
    bytesVal*: seq[byte]

  ProtoMessage* = ref object
    fields*: seq[ProtoField]

proc newProtoMessage*(): ProtoMessage =
  ProtoMessage(fields: @[])

proc appendVarint*(buf: var seq[byte], value: uint64) {.inline.} =
  ## Append a varint directly into `buf` with no intermediate allocation.
  var v = value
  while v > 0x7F:
    buf.add(byte(v and 0x7F) or 0x80'u8)
    v = v shr 7
  buf.add(byte(v))

proc encodeVarint*(value: uint64): seq[byte] =
  result = newSeqOfCap[byte](10)
  result.appendVarint(value)

proc decodeVarint*(data: openArray[byte], pos: var int): uint64 =
  result = 0
  var shift = 0
  var bytesRead = 0
  while pos < data.len:
    let b = data[pos]
    inc pos
    inc bytesRead
    # A protobuf uint64 varint may only use bit 0 of the 10th payload byte.
    # Bits 1..6 (mask 0x7E) would overflow a 64-bit value once shift reaches 63.
    if (shift > 63 and (b and 0x7F) != 0) or
       (shift == 63 and (b and 0x7E) != 0):
      raise newException(ValueError, "protobuf varint exceeds 64 bits")
    result = result or (uint64(b and 0x7F) shl shift)
    if (b and 0x80) == 0:
      return
    if bytesRead >= 10:
      raise newException(ValueError, "protobuf varint too long")
    shift += 7
  raise newException(ValueError, "truncated protobuf varint")

proc addVarint*(msg: ProtoMessage, fieldNumber: int, value: uint64) =
  msg.fields.add(ProtoField(
    fieldNumber: fieldNumber,
    wireType: pftVarint,
    varintVal: value,
  ))

proc addBytes*(msg: ProtoMessage, fieldNumber: int, value: openArray[byte]) =
  msg.fields.add(ProtoField(
    fieldNumber: fieldNumber,
    wireType: pftLenDelim,
    bytesVal: @value,
  ))

proc addString*(msg: ProtoMessage, fieldNumber: int, value: string) =
  msg.fields.add(ProtoField(
    fieldNumber: fieldNumber,
    wireType: pftLenDelim,
    bytesVal: cast[seq[byte]](value),
  ))

proc encode*(msg: ProtoMessage): seq[byte] {.gcsafe.}

proc addMessage*(msg: ProtoMessage, fieldNumber: int, sub: ProtoMessage) {.gcsafe.} =
  msg.fields.add(ProtoField(
    fieldNumber: fieldNumber,
    wireType: pftLenDelim,
    bytesVal: sub.encode(),
  ))

proc encode*(msg: ProtoMessage): seq[byte] {.gcsafe.} =
  result = newSeqOfCap[byte](msg.fields.len * 6 + 16)
  for field in msg.fields:
    let tag = uint64(field.fieldNumber shl 3) or uint64(field.wireType.ord)
    result.appendVarint(tag)

    case field.wireType
    of pftVarint:
      result.appendVarint(field.varintVal)
    of pftLenDelim:
      result.appendVarint(uint64(field.bytesVal.len))
      result.add(field.bytesVal)
    of pft64Bit:
      for i in 0..<8:
        result.add(byte((field.varintVal shr (i * 8)) and 0xFF))
    of pft32Bit:
      for i in 0..<4:
        result.add(byte((field.varintVal shr (i * 8)) and 0xFF))

proc decode*(data: openArray[byte]): ProtoMessage =
  result = newProtoMessage()
  var pos = 0

  while pos < data.len:
    let tag = decodeVarint(data, pos)
    let fieldNumber = int(tag shr 3)
    if fieldNumber <= 0:
      raise newException(ValueError, "invalid protobuf field number: " & $fieldNumber)
    let wireType = case int(tag and 0x07)
      of 0: pftVarint
      of 1: pft64Bit
      of 2: pftLenDelim
      of 5: pft32Bit
      else:
        raise newException(ValueError, "unsupported protobuf wire type: " & $(tag and 0x07))

    var field = ProtoField(fieldNumber: fieldNumber, wireType: wireType)

    case wireType
    of pftVarint:
      field.varintVal = decodeVarint(data, pos)
    of pftLenDelim:
      let rawLength = decodeVarint(data, pos)
      if rawLength > uint64(int.high):
        raise newException(ValueError, "protobuf length-delimited field is too large")
      let length = int(rawLength)
      if pos + length > data.len:
        raise newException(ValueError, "truncated protobuf length-delimited field")
      field.bytesVal = data[pos ..< pos + length].toSeq
      pos += length
    of pft64Bit:
      if pos + 8 > data.len:
        raise newException(ValueError, "truncated protobuf 64-bit field")
      for i in 0..<8:
        field.varintVal = field.varintVal or (uint64(data[pos + i]) shl (i * 8))
      pos += 8
    of pft32Bit:
      if pos + 4 > data.len:
        raise newException(ValueError, "truncated protobuf 32-bit field")
      for i in 0..<4:
        field.varintVal = field.varintVal or (uint64(data[pos + i]) shl (i * 8))
      pos += 4

    result.fields.add(field)

proc getVarint*(msg: ProtoMessage, fieldNumber: int): uint64 =
  for field in msg.fields:
    if field.fieldNumber == fieldNumber and field.wireType == pftVarint:
      return field.varintVal
  return 0

proc getBytes*(msg: ProtoMessage, fieldNumber: int): seq[byte] =
  for field in msg.fields:
    if field.fieldNumber == fieldNumber and field.wireType == pftLenDelim:
      return field.bytesVal
  return @[]

proc getString*(msg: ProtoMessage, fieldNumber: int): string =
  let bytes = msg.getBytes(fieldNumber)
  if bytes.len > 0:
    return cast[string](bytes)
  return ""

proc getMessage*(msg: ProtoMessage, fieldNumber: int): ProtoMessage =
  let bytes = msg.getBytes(fieldNumber)
  if bytes.len > 0:
    return decode(bytes)
  return newProtoMessage()

proc hasField*(msg: ProtoMessage, fieldNumber: int): bool =
  for field in msg.fields:
    if field.fieldNumber == fieldNumber:
      return true
  return false

# ============================================
# WhatsApp-specific protobuf message builders
# ============================================

## Message field numbers
const
  ## All field numbers below are resolved at compile time from the schema
  ## (2.3000.1060740457) via `protoField!`. Any mismatch with the official
  ## protobuf schema is a compile error -- the client cannot "solo" the proto.

  # Message (top level)
  MsgConversation* = protoField("Message", "conversation")
  MsgSenderKeyDistributionMessage* = protoField("Message", "senderKeyDistributionMessage")
  MsgImageMessage* = protoField("Message", "imageMessage")
  MsgContactMessage* = protoField("Message", "contactMessage")
  MsgLocationMessage* = protoField("Message", "locationMessage")
  MsgExtTextMessage* = protoField("Message", "extendedTextMessage")
  MsgDocumentMessage* = protoField("Message", "documentMessage")
  MsgAudioMessage* = protoField("Message", "audioMessage")
  MsgVideoMessage* = protoField("Message", "videoMessage")
  MsgCall* = protoField("Message", "call")
  MsgDeviceSentMessage* = protoField("Message", "deviceSentMessage")
  MsgStickerMessage* = protoField("Message", "stickerMessage")
  MsgReactionMessage* = protoField("Message", "reactionMessage")
  MsgEditedMessage* = protoField("Message", "editedMessage")
  MsgEditMessage* = MsgEditedMessage  # alias for existing send logic

  # Call (top-level message referenced by Message.call)
  CallKeyField* = protoField("Message.Call", "callKey")

  # Message.SenderKeyDistributionMessage
  SkdmGroupId* = protoField("Message.SenderKeyDistributionMessage", "groupId")
  SkdmAxolotlBytes* = protoField("Message.SenderKeyDistributionMessage", "axolotlSenderKeyDistributionMessage")

  # MessageKey
  MsgKeyRemoteJid* = protoField("MessageKey", "remoteJid")
  MsgKeyFromMe* = protoField("MessageKey", "fromMe")
  MsgKeyId* = protoField("MessageKey", "id")
  MsgKeyParticipant* = protoField("MessageKey", "participant")

  # WebMessageInfo
  WmiKey* = protoField("WebMessageInfo", "key")
  WmiMessage* = protoField("WebMessageInfo", "message")
  WmiTimestamp* = protoField("WebMessageInfo", "messageTimestamp")
  WmiStatus* = protoField("WebMessageInfo", "status")
  WmiParticipant* = protoField("WebMessageInfo", "participant")

  # ClientPayload
  CpUsername* = protoField("ClientPayload", "username")
  CpPassive* = protoField("ClientPayload", "passive")
  CpUserAgent* = protoField("ClientPayload", "userAgent")
  CpWebInfo* = protoField("ClientPayload", "webInfo")
  CpPushName* = protoField("ClientPayload", "pushName")
  CpSessionId* = protoField("ClientPayload", "sessionId")
  CpShortConnect* = protoField("ClientPayload", "shortConnect")
  CpConnectType* = protoField("ClientPayload", "connectType")
  CpConnectReason* = protoField("ClientPayload", "connectReason")
  CpDevice* = protoField("ClientPayload", "device")
  CpCompanionReg* = protoField("ClientPayload", "devicePairingData")
  CpPull* = protoField("ClientPayload", "pull")
  CpProduct* = protoField("ClientPayload", "product")
  CpLc* = protoField("ClientPayload", "lc")
  CpConnectAttemptCount* = protoField("ClientPayload", "connectAttemptCount")
  ## ClientPayload.Product enum
  ProductWhatsApp* = 0'u64
  ProductWhatsAppLid* = 4'u64

  # ClientPayload.UserAgent
  UaPlatform* = protoField("ClientPayload.UserAgent", "platform")
  UaAppVersion* = protoField("ClientPayload.UserAgent", "appVersion")
  UaMcc* = protoField("ClientPayload.UserAgent", "mcc")
  UaMnc* = protoField("ClientPayload.UserAgent", "mnc")
  UaOsVersion* = protoField("ClientPayload.UserAgent", "osVersion")
  UaManufacturer* = protoField("ClientPayload.UserAgent", "manufacturer")
  UaDevice* = protoField("ClientPayload.UserAgent", "device")
  UaOsBuildNumber* = protoField("ClientPayload.UserAgent", "osBuildNumber")
  UaPhoneId* = protoField("ClientPayload.UserAgent", "phoneId")
  UaReleaseChannel* = protoField("ClientPayload.UserAgent", "releaseChannel")
  UaLocaleLanguageIso6391* = protoField("ClientPayload.UserAgent", "localeLanguageIso6391")
  UaLocaleCountryIso31661Alpha2* = protoField("ClientPayload.UserAgent", "localeCountryIso31661Alpha2")
  UaDeviceType* = protoField("ClientPayload.UserAgent", "deviceType")
  ## ClientPayload.UserAgent.DeviceType enum: PHONE=0, TABLET=1, DESKTOP=2
  DeviceTypeDesktop* = 2'u64

  # ClientPayload.UserAgent.AppVersion
  AvPrimary* = protoField("ClientPayload.UserAgent.AppVersion", "primary")
  AvSecondary* = protoField("ClientPayload.UserAgent.AppVersion", "secondary")
  AvTertiary* = protoField("ClientPayload.UserAgent.AppVersion", "tertiary")
  AvQuaternary* = protoField("ClientPayload.UserAgent.AppVersion", "quaternary")

  # DeviceProps
  DpOs* = protoField("DeviceProps", "os")
  DpVersion* = protoField("DeviceProps", "version")
  DpPlatformType* = protoField("DeviceProps", "platformType")
  DpRequireFullSync* = protoField("DeviceProps", "requireFullSync")
  DpHistorySyncConfig* = protoField("DeviceProps", "historySyncConfig")

  # DeviceProps.AppVersion
  DpAvPrimary* = protoField("DeviceProps.AppVersion", "primary")
  DpAvSecondary* = protoField("DeviceProps.AppVersion", "secondary")
  DpAvTertiary* = protoField("DeviceProps.AppVersion", "tertiary")
  DpAvQuaternary* = protoField("DeviceProps.AppVersion", "quaternary")
  DpAvQuinary* = protoField("DeviceProps.AppVersion", "quinary")

  # DeviceProps.HistorySyncConfig
  HscStorageQuotaMb* = protoField("DeviceProps.HistorySyncConfig", "storageQuotaMb")
  HscInlineInitialPayloadInE2EeMsg* = protoField("DeviceProps.HistorySyncConfig", "inlineInitialPayloadInE2EeMsg")
  HscSupportCallLogHistory* = protoField("DeviceProps.HistorySyncConfig", "supportCallLogHistory")
  HscSupportBotUserAgentChatHistory* = protoField("DeviceProps.HistorySyncConfig", "supportBotUserAgentChatHistory")
  HscSupportCagReactionsAndPolls* = protoField("DeviceProps.HistorySyncConfig", "supportCagReactionsAndPolls")
  HscSupportBizHostedMsg* = protoField("DeviceProps.HistorySyncConfig", "supportBizHostedMsg")
  HscSupportRecentSyncChunkMessageCountTuning* = protoField("DeviceProps.HistorySyncConfig", "supportRecentSyncChunkMessageCountTuning")
  HscSupportHostedGroupMsg* = protoField("DeviceProps.HistorySyncConfig", "supportHostedGroupMsg")
  HscSupportFbidBotChatHistory* = protoField("DeviceProps.HistorySyncConfig", "supportFbidBotChatHistory")
  HscSupportMessageAssociation* = protoField("DeviceProps.HistorySyncConfig", "supportMessageAssociation")
  HscSupportGroupHistory* = protoField("DeviceProps.HistorySyncConfig", "supportGroupHistory")
  HscThumbnailSyncDaysLimit* = protoField("DeviceProps.HistorySyncConfig", "thumbnailSyncDaysLimit")
  HscSupportManusHistory* = protoField("DeviceProps.HistorySyncConfig", "supportManusHistory")
  HscSupportHatchHistory* = protoField("DeviceProps.HistorySyncConfig", "supportHatchHistory")

  # ClientPayload.DevicePairingRegistrationData (CompanionRegData)
  CrdERegId* = protoField("ClientPayload.DevicePairingRegistrationData", "eRegid")
  CrdEKeyType* = protoField("ClientPayload.DevicePairingRegistrationData", "eKeytype")
  CrdEIdent* = protoField("ClientPayload.DevicePairingRegistrationData", "eIdent")
  CrdESkeyId* = protoField("ClientPayload.DevicePairingRegistrationData", "eSkeyId")
  CrdESkeyVal* = protoField("ClientPayload.DevicePairingRegistrationData", "eSkeyVal")
  CrdESkeySig* = protoField("ClientPayload.DevicePairingRegistrationData", "eSkeySig")
  CrdBuildHash* = protoField("ClientPayload.DevicePairingRegistrationData", "buildHash")
  CrdCompanionProps* = protoField("ClientPayload.DevicePairingRegistrationData", "deviceProps")

  # HandshakeMessage
  HmClientHello* = protoField("HandshakeMessage", "clientHello")
  HmServerHello* = protoField("HandshakeMessage", "serverHello")
  HmClientFinish* = protoField("HandshakeMessage", "clientFinish")

  # Platform enum values
  PlatformWeb* = 14'u64
  PlatformDesktop* = 15'u64
  WebSubPlatformWebBrowser* = 0'u64
  DevicePropsPlatformUnknown* = 0'u64
  DevicePropsPlatformChrome* = 1'u64
  DevicePropsPlatformDesktop* = 7'u64
  WaVersionTertiary* = 1060827762'u64        # app version 2.3000.1060827762

  # ConnectType / ConnectReason enum values
  ConnectTypeWifiUnknown* = 1'u64
  ConnectReasonUserActivated* = 1'u64

proc buildTextMessage*(text: string): ProtoMessage =
  ## Build a simple text conversation message
  let msg = newProtoMessage()
  msg.addString(MsgConversation, text)
  return msg

proc buildCallMessage*(callKey: seq[byte]): ProtoMessage =
  ## Build a Call message (Message.call field 10, callKey field 1)
  ## callKey is a 32-byte random key used for SRTP media encryption.
  ## Message { call(10) { callKey(1)=32 random bytes } }
  let callMsg = newProtoMessage()
  callMsg.addBytes(CallKeyField, callKey)
  let msg = newProtoMessage()
  msg.addMessage(MsgCall, callMsg)
  return msg

proc EVP_Digest(data: pointer, count: csize_t, md: ptr byte,
                mdLen: ptr cuint, mdType: pointer, impl: pointer): cint
  {.importc, header: "<openssl/evp.h>".}
proc EVP_md5(): pointer {.importc, header: "<openssl/evp.h>".}

proc buildVersionHash*(version: string): seq[byte] =
  ## MD5 build hash via OpenSSL: DevicePairingRegistrationData.buildHash = md5(version).
  result = newSeq[byte](16)
  var mdLen = cuint(16)
  let dataPtr = if version.len > 0: unsafeAddr version[0] else: nil
  if EVP_Digest(dataPtr, csize_t(version.len), addr result[0], addr mdLen,
                EVP_md5(), nil) != 1:
    raise newException(CatchableError, "MD5 digest failed")

proc defaultDeviceOs*(): string =
  when defined(macosx): "Mac OS"
  elif defined(windows): "Windows"
  else: "Linux"

proc defaultDeviceOsVersion*(): string =
  when defined(macosx): "15.1.0"
  elif defined(windows): "10.0.22621"
  else: "6.8.0"

proc buildDeviceProps*(osName: string = "", osVersion: string = "",
                       platformType: uint64 = DevicePropsPlatformChrome,
                       storageQuotaMb: int = 0): seq[byte] =
  ## DeviceProps builder:
  ##   DeviceProps { os(1)="Mac OS", version(2)={primary(1)=15, secondary(2)=1,
  ##                 tertiary(3)=0}, platformType(3)=1 (CHROME), requireFullSync(4)=false,
  ##                 historySyncConfig(5)={ storageQuotaMb(1), inlineInitialPayloadInE2EeMsg(2)=true,
  ##                 supportCallLogHistory(3)=true, supportGroupHistory(11)=true, ... } }
  ## os = OS name, version = OS version split, platformType = CHROME(1);
  ## storageQuotaMb is only sent when known.
  let os = if osName.len > 0: osName else: defaultDeviceOs()
  let verStr = if osVersion.len > 0: osVersion else: defaultDeviceOsVersion()
  let props = newProtoMessage()
  props.addString(DpOs, os)

  var parts: seq[int] = @[]
  for p in verStr.split('.'):
    if p.len == 0: continue
    try: parts.add(parseInt(p))
    except ValueError: discard
  if parts.len > 0:
    let version = newProtoMessage()
    version.addVarint(DpAvPrimary, uint64(parts[0]))
    if parts.len > 1: version.addVarint(DpAvSecondary, uint64(parts[1]))
    if parts.len > 2: version.addVarint(DpAvTertiary, uint64(parts[2]))
    props.addMessage(DpVersion, version)
  props.addVarint(DpPlatformType, platformType)
  props.addVarint(DpRequireFullSync, 0)

  let history = newProtoMessage()
  if storageQuotaMb > 0:
    history.addVarint(HscStorageQuotaMb, uint64(storageQuotaMb))
  history.addVarint(HscInlineInitialPayloadInE2EeMsg, 1)
  history.addVarint(HscSupportCallLogHistory, 1)
  history.addVarint(HscSupportBotUserAgentChatHistory, 1)
  history.addVarint(HscSupportCagReactionsAndPolls, 1)
  history.addVarint(HscSupportBizHostedMsg, 1)
  history.addVarint(HscSupportRecentSyncChunkMessageCountTuning, 1)
  history.addVarint(HscSupportHostedGroupMsg, 1)
  history.addVarint(HscSupportFbidBotChatHistory, 1)
  history.addVarint(HscSupportMessageAssociation, 1)
  history.addVarint(HscSupportGroupHistory, 1)
  history.addVarint(HscThumbnailSyncDaysLimit, 60)
  history.addVarint(HscSupportManusHistory, 1)
  history.addVarint(HscSupportHatchHistory, 1)
  props.addMessage(DpHistorySyncConfig, history)

  result = props.encode()

proc buildExtTextMessage*(text: string, title: string = "",
                           description: string = ""): ProtoMessage =
  ## Build an extended text message
  let extMsg = newProtoMessage()
  extMsg.addString(1, text)  # text
  if title.len > 0:
    extMsg.addString(2, title)
  if description.len > 0:
    extMsg.addString(5, description)

  let msg = newProtoMessage()
  msg.addMessage(MsgExtTextMessage, extMsg)
  return msg

proc buildMessageKey*(remoteJid: string, fromMe: bool, id: string,
                       participant: string = ""): ProtoMessage =
  ## Build a MessageKey protobuf
  let key = newProtoMessage()
  key.addString(MsgKeyRemoteJid, remoteJid)
  key.addVarint(MsgKeyFromMe, if fromMe: 1'u64 else: 0'u64)
  key.addString(MsgKeyId, id)
  if participant.len > 0:
    key.addString(MsgKeyParticipant, participant)
  return key

proc buildClientPayload*(username: string, passive: bool,
                          pushName: string): ProtoMessage =
  ## Build ClientPayload for initial connection
  let payload = newProtoMessage()
  payload.addVarint(CpUsername, uint64(parseInt(username)))
  payload.addVarint(CpPassive, if passive: 1'u64 else: 0'u64)

  # UserAgent
  let ua = newProtoMessage()
  ua.addVarint(UaPlatform, PlatformWeb)

  let appVersion = newProtoMessage()
  appVersion.addVarint(AvPrimary, 2)
  appVersion.addVarint(AvSecondary, 3000)
  appVersion.addVarint(AvTertiary, WaVersionTertiary)
  ua.addMessage(UaAppVersion, appVersion)

  ua.addString(UaMcc, "000")
  ua.addString(UaMnc, "000")
  ua.addString(UaOsVersion, "0.1")
  ua.addString(UaManufacturer, "")
  ua.addString(UaDevice, "Desktop")
  ua.addString(UaOsBuildNumber, "0.1")
  ua.addString(UaPhoneId, "")
  ua.addString(UaLocaleLanguageIso6391, "en")
  ua.addString(UaLocaleCountryIso31661Alpha2, "US")
  ua.addVarint(UaReleaseChannel, 0)  # RELEASE

  payload.addMessage(CpUserAgent, ua)

  # WebInfo
  let webInfo = newProtoMessage()
  webInfo.addVarint(4, WebSubPlatformWebBrowser)
  payload.addMessage(CpWebInfo, webInfo)

  payload.addString(CpPushName, pushName)
  payload.addVarint(CpConnectType, ConnectTypeWifiUnknown)
  payload.addVarint(CpConnectReason, ConnectReasonUserActivated)
  payload.addVarint(CpPull, 0)

  return payload

proc buildCompanionRegData*(registrationId: uint32, identityKey: openArray[byte],
                             signedPreKeyId: uint32, signedPreKey: openArray[byte],
                             signedPreKeySig: openArray[byte]): ProtoMessage =
  ## Build CompanionRegData for device registration
  let reg = newProtoMessage()
  if signedPreKeyId > 0x00FF_FFFF'u32:
    raise newException(ValueError, "signed pre-key id exceeds 24-bit maximum (0xFFFFFF)")

  # Registration ID - big endian encoded
  var regIdBytes: seq[byte] = @[
    byte(registrationId shr 24),
    byte((registrationId shr 16) and 0xFF),
    byte((registrationId shr 8) and 0xFF),
    byte(registrationId and 0xFF)
  ]
  reg.addBytes(CrdERegId, regIdBytes)
  reg.addBytes(CrdEKeyType, [5'u8])  # Curve25519
  reg.addBytes(CrdEIdent, identityKey)

  var skeyIdBytes: seq[byte] = @[
    byte((signedPreKeyId shr 16) and 0xFF),
    byte((signedPreKeyId shr 8) and 0xFF),
    byte(signedPreKeyId and 0xFF)
  ]
  reg.addBytes(CrdESkeyId, skeyIdBytes)
  reg.addBytes(CrdESkeyVal, signedPreKey)
  reg.addBytes(CrdESkeySig, signedPreKeySig)
  reg.addBytes(CrdBuildHash, buildVersionHash(WaVersionString))
  reg.addBytes(CrdCompanionProps, buildDeviceProps())

  return reg

proc buildSkdmMessage*(groupJid: string, skdmBytes: openArray[byte]): ProtoMessage =
  ## Build a Message proto containing a SenderKeyDistributionMessage.
  ## This is used for SKDM DMs sent to each group participant device.
  ## Wire format: Message { senderKeyDistributionMessage { groupId: groupJid,
  ##                        axolotlSenderKeyDistributionMessage: skdmBytes } }
  let inner = newProtoMessage()
  inner.addString(SkdmGroupId, groupJid)
  inner.addBytes(SkdmAxolotlBytes, skdmBytes)
  let outer = newProtoMessage()
  outer.addMessage(MsgSenderKeyDistributionMessage, inner)
  return outer

proc contentField*(msg: ProtoMessage): int =
  ## Return the first (lowest-numbered) content field of a Message protobuf.
  ## Fields are serialized in ascending field-number order, so the first field
  ## is the primary content type — enabling O(1) case dispatch.
  if msg == nil or msg.fields.len == 0: return 0
  result = msg.fields[0].fieldNumber
  for f in msg.fields:
    if f.fieldNumber < result:
      result = f.fieldNumber
