## Binary encoder -- encodes WaBinaryNode trees into the binary XML format.
## Wire rules:
##   1. empty string -> BINARY_8 0x00
##   2. dictionary token -> byte(index+1) or [236+dict, index]
##   3. nibble-packed string (0-9 . -, len <= 127) -> NIBBLE_8
##   4. hex-packed string (0-9 A-F, len <= 127) -> HEX_8
##   5. lossless JID -> AD_JID (247) or JID_PAIR (250)
##   6. otherwise raw UTF-8 bytes with BINARY_8 / BINARY_20 / BINARY_32

import std/[tables, strutils]
import wa_binary, wa_tokens

type
  WaBinaryWriter* = ref object
    data: seq[byte]

proc newWriter*(capacity: int = 256): WaBinaryWriter {.gcsafe.} =
  WaBinaryWriter(data: newSeqOfCap[byte](capacity))

proc writeByte*(w: WaBinaryWriter, b: byte) {.inline.} =
  w.data.add(b)

proc writeBytes*(w: WaBinaryWriter, bs: openArray[byte]) {.inline.} =
  if bs.len > 0:
    w.data.add(bs)

proc writeInt16*(w: WaBinaryWriter, v: uint16) {.inline.} =
  w.data.add(byte(v shr 8))
  w.data.add(byte(v and 0xFF))

proc writeInt20*(w: WaBinaryWriter, v: uint32) {.inline.} =
  w.data.add(byte((v shr 16) and 0x0F))
  w.data.add(byte((v shr 8) and 0xFF))
  w.data.add(byte(v and 0xFF))

proc writeInt32*(w: WaBinaryWriter, v: uint32) {.inline.} =
  w.data.add(byte(v shr 24))
  w.data.add(byte((v shr 16) and 0xFF))
  w.data.add(byte((v shr 8) and 0xFF))
  w.data.add(byte(v and 0xFF))

proc writeByteLength*(w: WaBinaryWriter, length: int) {.inline.} =
  if length >= 1 shl 32:
    raise newException(ValueError, "binary string too large for WAP protocol")
  if length < 256:
    w.writeByte(BinaryTag8)
    w.writeByte(byte(length))
  elif length < 1 shl 20:
    w.writeByte(BinaryTag20)
    w.writeInt20(uint32(length))
  else:
    w.writeByte(BinaryTag32)
    w.writeInt32(uint32(length))

proc writeStringRaw*(w: WaBinaryWriter, s: string) {.inline.} =
  w.writeByteLength(s.len)
  if s.len > 0:
    let oldLen = w.data.len
    w.data.setLen(oldLen + s.len)
    copyMem(addr w.data[oldLen], unsafeAddr s[0], s.len)

proc packNibble(c: char): byte {.inline, gcsafe.} =
  case c
  of '0'..'9': byte(ord(c) - ord('0'))
  of '-': 10'u8
  of '.': 11'u8
  else: 15'u8  # padding nibble

proc packHex(c: char): byte {.inline, gcsafe.} =
  case c
  of '0'..'9': byte(ord(c) - ord('0'))
  of 'A'..'F': byte(ord(c) - ord('A') + 10)
  else: 15'u8  # padding nibble

proc writePackedBytes*(w: WaBinaryWriter, value: string, nibble: bool) {.gcsafe.} =
  ## Pack a nibble (0-9 . -) or uppercase hex (0-9 A-F) string into NIBBLE_8 / HEX_8.
  if value.len > int(PackedMax):
    raise newException(ValueError, "too many bytes to pack")
  let tag = if nibble: BinaryTagNibble else: BinaryTagHex
  w.writeByte(tag)
  var header = byte((value.len + 1) div 2)
  if (value.len and 1) != 0:
    header = header or 0x80'u8
  w.writeByte(header)
  var i = 0
  while i + 1 < value.len:
    let hi = if nibble: packNibble(value[i]) else: packHex(value[i])
    let lo = if nibble: packNibble(value[i + 1]) else: packHex(value[i + 1])
    w.writeByte((hi shl 4) or lo)
    i += 2
  if i < value.len:
    let hi = if nibble: packNibble(value[i]) else: packHex(value[i])
    w.writeByte((hi shl 4) or 0x0F'u8)  # padding nibble = 0xF

proc isNibble(s: string): bool {.inline, gcsafe.} =
  if s.len == 0 or s.len > int(PackedMax):
    return false
  for c in s:
    if not (c in {'0'..'9', '-', '.'}):
      return false
  return true

proc isHex(s: string): bool {.inline, gcsafe.} =
  ## Only uppercase hex (0-9 A-F) is packed as HEX_8; lowercase is raw bytes.
  if s.len == 0 or s.len > int(PackedMax):
    return false
  for c in s:
    if not (c in {'0'..'9', 'A'..'F'}):
      return false
  return true

proc writeTokenFromMap(w: WaBinaryWriter, entry: TokenMapEntry) {.inline.} =
  if entry.dictIndex < 0:
    w.writeByte(byte(entry.tokenIndex + 1))  # 0 is LIST_EMPTY
  else:
    w.writeByte(DictionaryTags[entry.dictIndex])
    w.writeByte(byte(entry.tokenIndex))

proc writeStringToken*(w: WaBinaryWriter, token: string) {.gcsafe.} =
  let entry = lookupToken(token)
  if entry.tokenIndex >= 0:
    w.writeTokenFromMap(entry)
  else:
    w.writeStringRaw(token)

proc writeString*(w: WaBinaryWriter, s: string) {.gcsafe.}

proc writeJidAD*(w: WaBinaryWriter, jid: JID) {.gcsafe.} =
  ## Encode AD_JID (tag 247): [247, domainType, device, user_string]
  w.writeByte(BinaryTagJidAD)
  w.writeByte(byte(jid.domainType))
  w.writeByte(jid.device)
  w.writeString(jid.user)

proc writeJidPair*(w: WaBinaryWriter, user: string, server: string) {.gcsafe.} =
  ## Encode JID_PAIR (tag 250): [250, user_string|LIST_EMPTY, server_string]
  w.writeByte(BinaryTagJidPair)
  if user.len > 0:
    w.writeString(user)
  else:
    w.writeByte(ListEmpty)
  w.writeStringToken(server)

proc isCanonicalDevice(s: string): bool {.inline, gcsafe.} =
  ## Canonical decimal integer 0..255 without sign or leading zeros.
  if s.len == 0 or s.len > 3: return false
  if s == "0": return true
  if s[0] < '1' or s[0] > '9': return false
  var v = 0
  for c in s:
    if c < '0' or c > '9': return false
    v = v * 10 + (ord(c) - ord('0'))
  return v <= 255

proc getLosslessJid(s: string): tuple[ok: bool, user, server: string, device: int, isAd: bool] {.gcsafe.} =
  ## Return the JID decomposition only if encoding/decoding is lossless.
  let atIdx = s.find('@')
  if atIdx < 0: return
  let server = s[atIdx + 1 .. ^1]
  if server.len == 0 or s.find('@', atIdx + 1) >= 0:
    return  # empty server or extra '@' would nest JID tokens
  let userCombined = s[0 ..< atIdx]
  let colonIdx = userCombined.find(':')
  if colonIdx < 0:
    if userCombined & "@" & server != s: return
    return (ok: true, user: userCombined, server: server, device: -1, isAd: false)

  # Device suffix: only AD_JID servers, no '_agent', canonical 0..255
  if server notin AdJidServers: return
  let user = userCombined[0 ..< colonIdx]
  let deviceStr = userCombined[colonIdx + 1 .. ^1]
  if user.len == 0 or '_' in user or not isCanonicalDevice(deviceStr): return
  return (ok: true, user: user, server: server,
          device: parseInt(deviceStr), isAd: true)

proc writeString*(w: WaBinaryWriter, s: string) {.gcsafe.} =
  ## Write a string value: empty -> BINARY_8 0x00; dictionary token -> token byte;
  ## nibble/hex pack when possible; else BINARY_8 / BINARY_20 / BINARY_32.
  if s.len == 0:
    w.writeByte(BinaryTag8)
    w.writeByte(0)
    return

  let entry = lookupToken(s)
  if entry.tokenIndex >= 0:
    w.writeTokenFromMap(entry)
    return

  if isNibble(s):
    w.writePackedBytes(s, true)
    return
  if isHex(s):
    w.writePackedBytes(s, false)
    return

  let jid = getLosslessJid(s)
  if jid.ok:
    if jid.isAd:
      let domainType = case jid.server
        of ServerLid: jdtLid
        of ServerHosted: jdtHosted
        of ServerHostedLid: jdtHostedLid
        else: jdtWhatsApp
      w.writeByte(BinaryTagJidAD)
      w.writeByte(byte(domainType))
      w.writeByte(byte(jid.device))
      w.writeString(jid.user)
    else:
      w.writeJidPair(jid.user, jid.server)
    return

  w.writeStringRaw(s)

proc writeListStart*(w: WaBinaryWriter, length: int) {.inline.} =
  if length == 0:
    w.writeByte(ListEmpty)
  elif length < 256:
    w.writeByte(ListTag8)
    w.writeByte(byte(length))
  else:
    w.writeByte(ListTag16)
    w.writeInt16(uint16(length))

proc writeNode*(w: WaBinaryWriter, node: WaBinaryNode) {.gcsafe.} =
  if node == nil:
    return
  let numAttrs = node.attrs.len
  let hasContent = node.content.len > 0 or node.children.len > 0 or node.textContent.len > 0
  w.writeListStart(1 + 2 * numAttrs + (if hasContent: 1 else: 0))
  w.writeString(node.tag)
  for key, value in node.attrs:
    w.writeString(key)
    w.writeString(value)
  if node.children.len > 0:
    w.writeListStart(node.children.len)
    for child in node.children:
      w.writeNode(child)
  elif node.content.len > 0:
    w.writeByteLength(node.content.len)
    w.writeBytes(node.content)
  elif node.textContent.len > 0:
    w.writeString(node.textContent)

proc encode*(node: WaBinaryNode): seq[byte] {.gcsafe.} =
  ## Encode a node to bytes with the leading 0x00 frame flag byte.
  let writer = newWriter(256)
  writer.writeByte(0)
  writer.writeNode(node)
  return writer.data

proc getOutput*(w: WaBinaryWriter): seq[byte] {.inline, gcsafe.} =
  w.data
