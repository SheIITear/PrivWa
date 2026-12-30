## Binary decoder -- decodes the binary XML format into WaBinaryNode trees.
## Wire rules: 4 dictionary tables (single-byte + DICTIONARY_0..3 double-byte),
## nibble/hex unpacking, AD_JID(247) / JID_PAIR(250) / FB_JID(246) / INTEROP_JID(245).
## Example: 00 00 07 "message" 0A 00 04 4D7367 ...  decodes to
##   <message id="..." to="..." type="text"><enc v="2" type="pkmsg">..</enc></message>

import std/tables
import wa_binary, wa_tokens

# zlib decompression via C library (dylib name differs per platform)
const zlibLib =
  when defined(macosx): "libz.dylib"
  elif defined(windows): "zlib1.dll"
  else: "libz.so.1"

proc zlibUncompress(dest: ptr uint8, destLen: ptr culong,
                    source: ptr uint8, sourceLen: culong): cint
  {.cdecl, importc: "uncompress", dynlib: zlibLib.}
proc zlibCompressRaw(dest: ptr uint8, destLen: ptr culong,
                     source: ptr uint8, sourceLen: culong): cint
  {.cdecl, importc: "compress", dynlib: zlibLib.}

proc zlibCompress*(data: openArray[byte]): seq[byte] =
  ## Compress a binary payload with zlib (for frames with flags bit 1 set).
  var destLen = culong(data.len + (data.len div 1000) + 64)
  result = newSeq[uint8](destLen)
  if data.len > 0:
    let rc = zlibCompressRaw(addr result[0], addr destLen,
                             unsafeAddr data[0], culong(data.len))
    if rc != 0:
      raise newException(ValueError, "zlib compression failed: " & $rc)
  result.setLen(int(destLen))

type
  WaBinaryReader* = ref object
    data: seq[byte]
    pos: int

proc newReader*(data: seq[byte]): WaBinaryReader {.inline.} =
  WaBinaryReader(data: data, pos: 0)

proc remaining*(r: WaBinaryReader): int {.inline.} =
  r.data.len - r.pos

proc readByte*(r: WaBinaryReader): byte {.inline.} =
  if r.pos >= r.data.len:
    raise newException(IOError, "unexpected end of data at pos " & $r.pos)
  result = r.data[r.pos]
  inc r.pos

proc readBytes*(r: WaBinaryReader, count: int): seq[byte] {.inline.} =
  if count < 0 or r.pos + count > r.data.len:
    raise newException(IOError, "unexpected end of data: need " & $count & " bytes at pos " & $r.pos)
  result = r.data[r.pos ..< r.pos + count]
  r.pos += count

proc readStringBytes*(r: WaBinaryReader, count: int): string {.inline.} =
  if count < 0 or r.pos + count > r.data.len:
    raise newException(IOError, "unexpected end of data: need " & $count & " bytes at pos " & $r.pos)
  result = newString(count)
  if count > 0:
    copyMem(addr result[0], unsafeAddr r.data[r.pos], count)
  r.pos += count

proc readInt16*(r: WaBinaryReader): uint16 {.inline.} =
  let b1 = r.readByte()
  let b2 = r.readByte()
  (uint16(b1) shl 8) or uint16(b2)

proc readInt20*(r: WaBinaryReader): uint32 {.inline.} =
  let b1 = r.readByte()
  let b2 = r.readByte()
  let b3 = r.readByte()
  (uint32(b1 and 0x0F) shl 16) or (uint32(b2) shl 8) or uint32(b3)

proc readInt32*(r: WaBinaryReader): uint32 {.inline.} =
  let b1 = r.readByte()
  let b2 = r.readByte()
  let b3 = r.readByte()
  let b4 = r.readByte()
  (uint32(b1) shl 24) or (uint32(b2) shl 16) or (uint32(b3) shl 8) or uint32(b4)

proc unpackHex(v: byte): char {.inline.} =
  if v < 10: char(ord('0') + int(v))
  elif v < 16: char(ord('A') + int(v) - 10)
  else: raise newException(ValueError, "invalid hex nibble: " & $v)

proc unpackNibble(v: byte): char {.inline.} =
  case v
  of 0..9: char(ord('0') + int(v))
  of 10: '-'
  of 11: '.'
  of 15: '\0'  # padding (stripped below)
  else: raise newException(ValueError, "invalid nibble: " & $v)

proc readPacked8*(r: WaBinaryReader, tag: byte): string =
  let startByte = r.readByte()
  let byteLen = int(startByte and 0x7F)
  let odd = (startByte shr 7) != 0
  result = newStringOfCap(byteLen * 2)
  for i in 0 ..< byteLen:
    let b = r.readByte()
    let hi = b shr 4
    let lo = b and 0x0F
    if tag == BinaryTagNibble:
      result.add(unpackNibble(hi))
      result.add(unpackNibble(lo))
    else:
      result.add(unpackHex(hi))
      result.add(unpackHex(lo))
  if odd:
    result.setLen(result.len - 1)

proc readString*(r: WaBinaryReader, tag: byte): string
proc readNextString*(r: WaBinaryReader): string

proc readJidAD*(r: WaBinaryReader): string =
  ## AD_JID (247): domainType(1), device(1), user(string)
  let rawDomainType = r.readByte()
  let device = r.readByte()
  let user = r.readNextString()
  let server = case rawDomainType
    of 0: ServerWhatsApp
    of 1: ServerLid
    of 128: ServerHosted
    of 129: ServerHostedLid
    else: raise newException(ValueError, "invalid AD_JID domain type: " & $rawDomainType)
  if device > 0:
    user & ":" & $device & "@" & server
  else:
    user & "@" & server

proc readJidPair*(r: WaBinaryReader): string =
  let user = r.readNextString()
  let server = r.readNextString()
  if server.len == 0:
    raise newException(ValueError, "invalid JID_PAIR: empty server")
  if user.len > 0: user & "@" & server else: server

proc readFbJid*(r: WaBinaryReader): string =
  let user = r.readNextString()
  let device = r.readInt16()
  discard r.readNextString()  # server token
  user & ":" & $device & "@" & ServerWhatsApp

proc readInteropJid*(r: WaBinaryReader): string =
  let user = r.readNextString()
  let device = r.readInt16()
  let integrator = r.readInt16()
  var server = "interop"
  if r.remaining >= 1:
    let saved = r.pos
    try:
      let candidate = r.readNextString()
      if candidate.len > 0: server = candidate
    except CatchableError:
      r.pos = saved
  $integrator & "-" & user & ":" & $device & "@" & server

proc readNextString*(r: WaBinaryReader): string =
  r.readString(r.readByte())

proc readString*(r: WaBinaryReader, tag: byte): string =
  if tag >= 1 and tag <= 235:
    return SingleByteTokens[int(tag) - 1]
  case tag
  of DictionaryTag0, DictionaryTag1, DictionaryTag2, DictionaryTag3:
    let idx = int(r.readByte())
    let dict = DoubleByteTokens[int(tag - DictionaryTag0)]
    if idx >= dict.len:
      raise newException(ValueError, "invalid double token index " & $idx & " in dict " & $(tag - DictionaryTag0))
    return dict[idx]
  of ListEmpty:
    return ""
  of BinaryTag8:
    return r.readStringBytes(int(r.readByte()))
  of BinaryTag20:
    return r.readStringBytes(int(r.readInt20()))
  of BinaryTag32:
    return r.readStringBytes(int(r.readInt32()))
  of BinaryTagJidPair:
    return r.readJidPair()
  of FbJidTag:
    return r.readFbJid()
  of InteropJidTag:
    return r.readInteropJid()
  of BinaryTagJidAD:
    return r.readJidAD()
  of BinaryTagHex, BinaryTagNibble:
    return r.readPacked8(tag)
  else:
    raise newException(ValueError, "invalid string tag: " & $tag & " at pos " & $(r.pos - 1))

proc isListTag(tag: byte): bool {.inline.} =
  tag == ListEmpty or tag == ListTag8 or tag == ListTag16

proc readListSize*(r: WaBinaryReader, tag: byte): int {.inline.} =
  case tag
  of ListEmpty: 0
  of ListTag8: int(r.readByte())
  of ListTag16: int(r.readInt16())
  else: raise newException(ValueError, "invalid list tag: " & $tag)

proc readNode*(r: WaBinaryReader): WaBinaryNode =
  let listSize = r.readListSize(r.readByte())
  if listSize == 0:
    raise newException(ValueError, "empty node list")
  let tag = r.readNextString()
  if tag.len == 0:
    raise newException(ValueError, "empty node tag")

  let attrsCount = (listSize - 1) div 2
  var attrs = initOrderedTable[string, string](attrsCount)
  for _ in 0 ..< attrsCount:
    let key = r.readNextString()
    let value = r.readNextString()
    attrs[key] = value

  result = newNode(tag, attrs)

  if listSize mod 2 == 0:
    let contentTag = r.readByte()
    if isListTag(contentTag):
      let childCount = r.readListSize(contentTag)
      result.children = newSeqOfCap[WaBinaryNode](childCount)
      for _ in 0 ..< childCount:
        result.children.add(r.readNode())
    else:
      case contentTag
      of BinaryTag8:
        result.content = r.readBytes(int(r.readByte()))
      of BinaryTag20:
        result.content = r.readBytes(int(r.readInt20()))
      of BinaryTag32:
        result.content = r.readBytes(int(r.readInt32()))
      else:
        result.textContent = r.readString(contentTag)

proc decode*(data: seq[byte]): WaBinaryNode =
  ## Decode a framed binary stanza. First byte is flags: bit 1 = zlib compressed.
  if data.len < 2:
    raise newException(ValueError, "data too short")

  let flags = data[0]
  var payload = data[1 .. ^1]

  if (flags and 2) != 0:
    # zlib: try progressively larger buffers to avoid repeated allocation
    var destLen = culong(max(payload.len * 8, 4096))
    var dest = newSeq[uint8](destLen)
    var rc = zlibUncompress(addr dest[0], addr destLen, addr payload[0], culong(payload.len))
    if rc != 0:
      destLen = culong(max(payload.len * 64, 65536))
      dest = newSeq[uint8](destLen)
      rc = zlibUncompress(addr dest[0], addr destLen, addr payload[0], culong(payload.len))
      if rc != 0:
        raise newException(ValueError, "zlib decompression failed: " & $rc)
    dest.setLen(int(destLen))
    payload = dest

  let reader = newReader(payload)
  if reader.remaining > 0:
    return reader.readNode()
  raise newException(ValueError, "no node data after header")
