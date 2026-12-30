## Typed message builders (polls, media, extended text, addons).
## Every field number is compile-time validated via `protoField`, so this module
## cannot drift from the protobuf schema.
##
## Example (poll creation Message.pollCreationMessage, field 42):
##   Message { pollCreationMessage { name(1)="Lunch?", options(2)=[
##     { optionName(1)="Pizza" }, { optionName(1)="Sushi" } ], selectableOptionsCount(3)=1 } }
## Example (image Message.imageMessage, field 3):
##   Message { imageMessage { url(1), mimetype(2)="image/jpeg", fileSha256(3),
##     fileLength(4), mediaKey(5), caption(6), ... } }

import std/[sequtils, base64, times, tables]
import wa_proto, wa_proto_schema, wa_media

export wa_proto, wa_proto_schema, wa_media

type
  MediaUploadInfo* = object
    mediaKey*: seq[byte]
    directPath*: string
    fileEncSha256*: seq[byte]
    fileSha256*: seq[byte]
    fileLength*: int
    mimetype*: string
    mediaKeyTimestamp*: int64

proc buildViewOnceMessage*(inner: ProtoMessage): ProtoMessage =
  ## Wrap a media Message in Message.viewOnceMessageV2 (field 55) =
  ## FutureProofMessage { message(1) = inner } and mark the inner media
  ## submessage with viewOnce = 1.
  ## Example:
  ##   Message { viewOnceMessageV2(55) { message(1) {
  ##     imageMessage(3) { ... viewOnce(25)=true } } } }
  if inner == nil:
    raise newException(ValueError, "view-once wrapper requires an inner message")
  # Mark the nested media submessage viewOnce flag when present.
  for i in 0 ..< inner.fields.len:
    let f = addr inner.fields[i]
    let voField = case f.fieldNumber
      of MsgImageMessage: protoField("Message.ImageMessage", "viewOnce")
      of MsgVideoMessage: protoField("Message.VideoMessage", "viewOnce")
      of MsgAudioMessage: protoField("Message.AudioMessage", "viewOnce")
      else: 0
    if voField > 0 and f.wireType == pftLenDelim:
      let nested = wa_proto.decode(f.bytesVal)
      nested.addVarint(voField, 1'u64)
      f.bytesVal = nested.encode()
      break
  let wrapper = newProtoMessage()
  wrapper.addMessage(protoField("Message.FutureProofMessage", "message"), inner)
  result = newProtoMessage()
  result.addMessage(protoField("Message", "viewOnceMessageV2"), wrapper)

proc buildContextInfo*(stanzaId: string = "", participant: string = "",
                       quotedMessage: ProtoMessage = nil): ProtoMessage =
  ## Message.ContextInfo (quoted reply / stanza reference).
  if stanzaId.len == 0 and participant.len == 0 and quotedMessage == nil:
    return nil
  result = newProtoMessage()
  if stanzaId.len > 0:
    result.addString(protoField("ContextInfo", "stanzaId"), stanzaId)
  if participant.len > 0:
    result.addString(protoField("ContextInfo", "participant"), participant)
  if quotedMessage != nil:
    result.addMessage(protoField("ContextInfo", "quotedMessage"), quotedMessage)

proc buildExtendedTextMessage*(text: string, title: string = "",
                               description: string = "",
                               contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Message.extendedTextMessage (field 6) — text + optional link preview + quote.
  let ext = newProtoMessage()
  ext.addString(protoField("Message.ExtendedTextMessage", "text"), text)
  if title.len > 0:
    ext.addString(protoField("Message.ExtendedTextMessage", "title"), title)
  if description.len > 0:
    ext.addString(protoField("Message.ExtendedTextMessage", "description"), description)
  if contextInfo != nil:
    ext.addMessage(protoField("Message.ExtendedTextMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgExtTextMessage, ext)

proc embedContextInfo*(msg: ProtoMessage, contextInfo: ProtoMessage) =
  ## Attach ContextInfo into an existing media/contact/location message sub-proto.
  if contextInfo == nil: return
  for i in 0..<msg.fields.len:
    let f = addr msg.fields[i]
    if f.wireType == pftLenDelim:
      let ctxField = case f.fieldNumber
        of MsgImageMessage: protoField("Message.ImageMessage", "contextInfo")
        of MsgVideoMessage: protoField("Message.VideoMessage", "contextInfo")
        of MsgAudioMessage: protoField("Message.AudioMessage", "contextInfo")
        of MsgDocumentMessage: protoField("Message.DocumentMessage", "contextInfo")
        of MsgStickerMessage: protoField("Message.StickerMessage", "contextInfo")
        of MsgContactMessage: protoField("Message.ContactMessage", "contextInfo")
        of MsgLocationMessage: protoField("Message.LocationMessage", "contextInfo")
        else: 0
      if ctxField > 0:
        let nested = wa_proto.decode(f.bytesVal)
        nested.addMessage(ctxField, contextInfo)
        f.bytesVal = nested.encode()
      return

proc buildImageMessage*(plaintext: openArray[byte], mediaType: MediaType,
                        info: MediaUploadInfo, caption: string = "",
                        width: int = 0, height: int = 0,
                        contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Encrypt raw image bytes and build Message.imageMessage (field 3).
  let enc = encryptMedia(plaintext, mediaType, info.mediaKey)
  let img = newProtoMessage()
  img.addString(protoField("Message.ImageMessage", "url"), info.directPath)
  img.addString(protoField("Message.ImageMessage", "mimetype"), info.mimetype)
  if caption.len > 0:
    img.addString(protoField("Message.ImageMessage", "caption"), caption)
  img.addBytes(protoField("Message.ImageMessage", "fileSha256"), info.fileSha256)
  img.addVarint(protoField("Message.ImageMessage", "fileLength"),
                if info.fileLength > 0: uint64(info.fileLength) else: uint64(enc.ciphertext.len))
  if width > 0: img.addVarint(protoField("Message.ImageMessage", "width"), uint64(width))
  if height > 0: img.addVarint(protoField("Message.ImageMessage", "height"), uint64(height))
  img.addBytes(protoField("Message.ImageMessage", "mediaKey"), info.mediaKey)
  img.addBytes(protoField("Message.ImageMessage", "fileEncSha256"), info.fileEncSha256)
  img.addString(protoField("Message.ImageMessage", "directPath"), info.directPath)
  if info.mediaKeyTimestamp > 0:
    img.addString(protoField("Message.ImageMessage", "mediaKeyTimestamp"), $info.mediaKeyTimestamp)
  if contextInfo != nil:
    img.addMessage(protoField("Message.ImageMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgImageMessage, img)

proc buildAudioMessage*(plaintext: openArray[byte], mediaType: MediaType,
                        info: MediaUploadInfo, ptt: bool = false,
                        seconds: int = 0,
                        contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Encrypt raw audio bytes and build Message.audioMessage (field 8).
  let enc = encryptMedia(plaintext, mediaType, info.mediaKey)
  let aud = newProtoMessage()
  aud.addString(protoField("Message.AudioMessage", "url"), info.directPath)
  aud.addString(protoField("Message.AudioMessage", "mimetype"), info.mimetype)
  aud.addBytes(protoField("Message.AudioMessage", "fileSha256"), info.fileSha256)
  aud.addVarint(protoField("Message.AudioMessage", "fileLength"),
                if info.fileLength > 0: uint64(info.fileLength) else: uint64(enc.ciphertext.len))
  if seconds > 0: aud.addVarint(protoField("Message.AudioMessage", "seconds"), uint64(seconds))
  aud.addVarint(protoField("Message.AudioMessage", "ptt"), if ptt: 1'u64 else: 0'u64)
  aud.addBytes(protoField("Message.AudioMessage", "mediaKey"), info.mediaKey)
  aud.addBytes(protoField("Message.AudioMessage", "fileEncSha256"), info.fileEncSha256)
  aud.addString(protoField("Message.AudioMessage", "directPath"), info.directPath)
  if contextInfo != nil:
    aud.addMessage(protoField("Message.AudioMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgAudioMessage, aud)

proc buildDocumentMessage*(plaintext: openArray[byte], mediaType: MediaType,
                           info: MediaUploadInfo, fileName: string,
                           caption: string = "",
                           contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Encrypt raw document bytes and build Message.documentMessage (field 7).
  let enc = encryptMedia(plaintext, mediaType, info.mediaKey)
  let doc = newProtoMessage()
  doc.addString(protoField("Message.DocumentMessage", "url"), info.directPath)
  doc.addString(protoField("Message.DocumentMessage", "mimetype"), info.mimetype)
  doc.addString(protoField("Message.DocumentMessage", "title"), fileName)
  doc.addBytes(protoField("Message.DocumentMessage", "fileSha256"), info.fileSha256)
  doc.addVarint(protoField("Message.DocumentMessage", "fileLength"),
                if info.fileLength > 0: uint64(info.fileLength) else: uint64(enc.ciphertext.len))
  doc.addBytes(protoField("Message.DocumentMessage", "mediaKey"), info.mediaKey)
  doc.addString(protoField("Message.DocumentMessage", "fileName"), fileName)
  doc.addBytes(protoField("Message.DocumentMessage", "fileEncSha256"), info.fileEncSha256)
  doc.addString(protoField("Message.DocumentMessage", "directPath"), info.directPath)
  if caption.len > 0:
    doc.addString(protoField("Message.DocumentMessage", "caption"), caption)
  if contextInfo != nil:
    doc.addMessage(protoField("Message.DocumentMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgDocumentMessage, doc)

proc buildVideoMessage*(plaintext: openArray[byte], mediaType: MediaType,
                        info: MediaUploadInfo, caption: string = "",
                        seconds: int = 0, width: int = 0, height: int = 0,
                        gifPlayback: bool = false,
                        contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Encrypt raw video bytes and build Message.videoMessage (field 9).
  let enc = encryptMedia(plaintext, mediaType, info.mediaKey)
  let vid = newProtoMessage()
  vid.addString(protoField("Message.VideoMessage", "url"), info.directPath)
  vid.addString(protoField("Message.VideoMessage", "mimetype"), info.mimetype)
  vid.addBytes(protoField("Message.VideoMessage", "fileSha256"), info.fileSha256)
  vid.addVarint(protoField("Message.VideoMessage", "fileLength"),
                if info.fileLength > 0: uint64(info.fileLength) else: uint64(enc.ciphertext.len))
  if seconds > 0: vid.addVarint(protoField("Message.VideoMessage", "seconds"), uint64(seconds))
  vid.addBytes(protoField("Message.VideoMessage", "mediaKey"), info.mediaKey)
  if caption.len > 0: vid.addString(protoField("Message.VideoMessage", "caption"), caption)
  if gifPlayback: vid.addVarint(protoField("Message.VideoMessage", "gifPlayback"), 1'u64)
  if width > 0: vid.addVarint(protoField("Message.VideoMessage", "width"), uint64(width))
  if height > 0: vid.addVarint(protoField("Message.VideoMessage", "height"), uint64(height))
  vid.addBytes(protoField("Message.VideoMessage", "fileEncSha256"), info.fileEncSha256)
  vid.addString(protoField("Message.VideoMessage", "directPath"), info.directPath)
  if contextInfo != nil:
    vid.addMessage(protoField("Message.VideoMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgVideoMessage, vid)

proc sha256Bytes*(data: openArray[byte]): seq[byte] =
  ## Convenience SHA-256 returning seq[byte].
  let h = noise.sha256(data)
  h.toSeq

proc buildPollCreationMessage*(name: string, options: seq[string],
                               selectableOptionsCount: int = 0,
                               encKey: seq[byte] = @[],
                               contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Message.pollCreationMessage (field 49) — poll with SHA-256 option hashes.
  let poll = newProtoMessage()
  if encKey.len > 0:
    poll.addBytes(protoField("Message.PollCreationMessage", "encKey"), encKey)
  poll.addString(protoField("Message.PollCreationMessage", "name"), name)
  for opt in options:
    let o = newProtoMessage()
    o.addString(protoField("Message.PollCreationMessage.Option", "optionName"), opt)
    o.addBytes(protoField("Message.PollCreationMessage.Option", "optionHash"), sha256Bytes(cast[seq[byte]](opt)))
    poll.addMessage(protoField("Message.PollCreationMessage", "options"), o)
  if selectableOptionsCount > 0:
    poll.addVarint(protoField("Message.PollCreationMessage", "selectableOptionsCount"),
                   uint64(selectableOptionsCount))
  if contextInfo != nil:
    poll.addMessage(protoField("Message.PollCreationMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(protoField("Message", "pollCreationMessage"), poll)

proc deriveAddonKey*(messageSecret: openArray[byte], stanzaId: string,
                     originalSender: string, addonSender: string,
                     useCase: string): seq[byte] =
  ## HKDF-SHA256(salt=zeros32, ikm=messageSecret,
  ##             info=stanzaId+originalSender+addonSender+useCase, 32)
  let info = stanzaId & originalSender & addonSender & useCase
  hkdf(salt = newSeq[byte](32), ikm = messageSecret,
       info = cast[seq[byte]](info), length = 32)

proc encryptAddon*(plaintext: openArray[byte], messageSecret: openArray[byte],
                   iv: array[12, byte], stanzaId: string,
                   originalSender: string, addonSender: string,
                   useCase: string): seq[byte] =
  ## AES-256-GCM seal of a message addon (poll vote, enc reaction, etc.).
  let keySeq = deriveAddonKey(messageSecret, stanzaId, originalSender, addonSender, useCase)
  var key: array[32, byte]
  for i in 0..<32: key[i] = keySeq[i]
  var aad = ""
  if useCase == "Poll Vote" or useCase == "Event Response":
    aad = stanzaId & "\0" & addonSender
  aesgcmEncrypt(key, iv, plaintext, cast[seq[byte]](aad))

proc decryptAddon*(encPayload: openArray[byte], messageSecret: openArray[byte],
                   iv: array[12, byte], stanzaId: string,
                   originalSender: string, addonSender: string,
                   useCase: string): seq[byte] =
  let keySeq = deriveAddonKey(messageSecret, stanzaId, originalSender, addonSender, useCase)
  var key: array[32, byte]
  for i in 0..<32: key[i] = keySeq[i]
  var aad = ""
  if useCase == "Poll Vote" or useCase == "Event Response":
    aad = stanzaId & "\0" & addonSender
  aesgcmDecrypt(key, iv, encPayload, cast[seq[byte]](aad))

proc buildPollVoteMessage*(key: ProtoMessage, selectedOptions: seq[string],
                           messageSecret: openArray[byte], iv: array[12, byte],
                           stanzaId: string, originalSender: string,
                           addonSender: string): ProtoMessage =
  ## Message.pollUpdateMessage (field 50) with AES-GCM encrypted PollVoteMessage.
  var hashes: seq[seq[byte]] = @[]
  var seen: Table[string, bool] = initTable[string, bool]()
  for opt in selectedOptions:
    let h = sha256Bytes(cast[seq[byte]](opt))
    let k = base64.encode(h)
    if k notin seen:
      seen[k] = true
      hashes.add(h)
  let voteProto = newProtoMessage()
  for h in hashes:
    voteProto.addBytes(protoField("Message.PollVoteMessage", "selectedOptions"), h)
  let encPayload = encryptAddon(voteProto.encode(), messageSecret, iv, stanzaId,
                                originalSender, addonSender, "Poll Vote")
  let update = newProtoMessage()
  update.addMessage(protoField("Message.PollUpdateMessage", "pollCreationMessageKey"), key)
  let voteMsg = newProtoMessage()
  voteMsg.addBytes(protoField("PollEncValue", "encPayload"), encPayload)
  voteMsg.addBytes(protoField("PollEncValue", "encIv"), iv.toSeq)
  update.addMessage(protoField("Message.PollUpdateMessage", "vote"), voteMsg)
  update.addVarint(protoField("Message.PollUpdateMessage", "senderTimestampMs"),
                   uint64(epochTime().int64 * 1000))
  result = newProtoMessage()
  result.addMessage(protoField("Message", "pollUpdateMessage"), update)

proc buildContactMessage*(displayName: string, vcard: string,
                          contextInfo: ProtoMessage = nil): ProtoMessage =
  let contact = newProtoMessage()
  contact.addString(protoField("Message.ContactMessage", "displayName"), displayName)
  contact.addString(protoField("Message.ContactMessage", "vcard"), vcard)
  if contextInfo != nil:
    contact.addMessage(protoField("Message.ContactMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgContactMessage, contact)

proc buildLocationMessage*(latitude: float64, longitude: float64,
                           name: string = "", address: string = "",
                           contextInfo: ProtoMessage = nil): ProtoMessage =
  ## Location coordinates are stored as degrees * 1e6 integers (fixed-point).
  let loc = newProtoMessage()
  loc.addVarint(protoField("Message.LocationMessage", "degreesLatitude"),
                uint64(int64(latitude * 1_000_000)))
  loc.addVarint(protoField("Message.LocationMessage", "degreesLongitude"),
                uint64(int64(longitude * 1_000_000)))
  if name.len > 0: loc.addString(protoField("Message.LocationMessage", "name"), name)
  if address.len > 0: loc.addString(protoField("Message.LocationMessage", "address"), address)
  if contextInfo != nil:
    loc.addMessage(protoField("Message.LocationMessage", "contextInfo"), contextInfo)
  result = newProtoMessage()
  result.addMessage(MsgLocationMessage, loc)
