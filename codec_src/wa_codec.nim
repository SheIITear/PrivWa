## Standalone framed codec used by the Elixir server.
## Imports the existing niwa protocol/crypto modules read-only; no protocol
## logic is duplicated here.

import std/[json, strutils, base64, tables]
import wa_binary, wa_encoder, wa_decoder, wa_proto, wa_proto_schema, signal, mlkem512

const
  CmdDecodeNode = 0x01'u8
  CmdEncodeNode = 0x02'u8
  CmdDecodeProto = 0x03'u8
  CmdEncodeProto = 0x04'u8
  CmdSignXEdDSA = 0x05'u8
  CmdVerifyXEdDSA = 0x06'u8
  CmdMlkem512Keygen = 0x07'u8
  CmdMlkem512Decap = 0x08'u8
  CmdEd25519BaseScalar = 0x09'u8
  CmdEd25519ScalarMult = 0x0A'u8
  MaxFrame = 16 * 1024 * 1024

# libsodium bindings (linked via --passL:-lsodium, see Dockerfile)
proc sodiumBaseScalar(q: ptr byte, n: ptr byte): cint {.
  importc: "crypto_scalarmult_ed25519_base", header: "<sodium.h>".}
proc sodiumScalarMult(q: ptr byte, n: ptr byte, p: ptr byte): cint {.
  importc: "crypto_scalarmult_ed25519", header: "<sodium.h>".}

type
  SchemaField = tuple[name: string, number: int]
  ProtoSchema = Table[string, seq[SchemaField]]

proc normName(s: string): string =
  for c in s:
    if c != '_' and c != '-':
      result.add(c.toLowerAscii())

proc buildSchema(): ProtoSchema =
  result = initTable[string, seq[SchemaField]]()
  for entry in ProtoSchemaEntries:
    let msg = entry[0]
    if not result.hasKey(msg):
      result[msg] = @[]
    result[msg].add((entry[1], entry[2]))

proc fieldName(schema: ProtoSchema, msg, name: string): string =
  ## Return the canonical schema field name; accepts snake_case input.
  if schema.hasKey(msg):
    let wanted = normName(name)
    for f in schema[msg]:
      if normName(f.name) == wanted:
        return f.name
  return name

proc fieldNumber(schema: ProtoSchema, msg, name: string): int =
  if schema.hasKey(msg):
    let wanted = normName(name)
    for f in schema[msg]:
      if normName(f.name) == wanted:
        return f.number
  return -1

proc toB64(data: openArray[byte]): string =
  if data.len == 0: return ""
  base64.encode(data)

proc fromB64(s: string): seq[byte] =
  if s.len == 0: return @[]
  cast[seq[byte]](base64.decode(s))

# ---------------- binary node JSON ----------------

proc nodeToJson(n: WaBinaryNode): JsonNode =
  result = newJObject()
  result["tag"] = %n.tag
  var attrs = newJObject()
  for k, v in n.attrs:
    attrs[k] = %v
  result["attrs"] = attrs
  if n.children.len > 0:
    var kids = newJArray()
    for child in n.children:
      kids.add(nodeToJson(child))
    result["children"] = kids
  elif n.content.len > 0:
    result["content_b64"] = %toB64(n.content)
  elif n.textContent.len > 0:
    result["content"] = %n.textContent

proc jsonToNode(j: JsonNode): WaBinaryNode =
  if j.kind != JObject or not j.hasKey("tag"):
    raise newException(ValueError, "node JSON must be an object with tag")
  var attrs = initOrderedTable[string, string]()
  if j.hasKey("attrs") and j["attrs"].kind == JObject:
    for k, v in j["attrs"]:
      case v.kind
      of JString: attrs[k] = v.getStr()
      of JInt: attrs[k] = $v.getBiggestInt()
      of JBool: attrs[k] = $v.getBool()
      else: raise newException(ValueError, "attribute values must be scalar")
  var children: seq[WaBinaryNode] = @[]
  if j.hasKey("children") and j["children"].kind == JArray:
    for c in j["children"]:
      children.add(jsonToNode(c))
  result = newWaBinaryNode(j["tag"].getStr(), attrs, children)
  if j.hasKey("content_b64") and j["content_b64"].kind == JString:
    result.content = fromB64(j["content_b64"].getStr())
  elif j.hasKey("content") and j["content"].kind == JString:
    result.textContent = j["content"].getStr()

# ---------------- node encoding (JID-aware attrs) ----------------
#
# JID-valued attributes whose value is a bare server name must be encoded as
# JID_PAIR with an empty user so decoders see a JID rather than a plain token.

const BareJidServers = [
  "s.whatsapp.net", "c.us", "g.us", "broadcast", "newsletter", "lid",
  "hosted", "hosted.lid", "bot", "msgr", "interop"
]

# Only attributes whose value is a JID may be encoded as JID_PAIR when the
# value is a bare server name (e.g. to="s.whatsapp.net", from="g.us").
# Without this whitelist a plain string attribute such as addressing_mode="lid"
# would be encoded as a JID and rejected by strict decoders.
const JidAttrKeys = [
  "to", "from", "jid", "participant", "participant_pn", "participant_lid",
  "sender_pn", "sender_lid", "peer_recipient_pn", "peer_recipient_lid", "recipient",
  "s_o", "s_o_pn", "creator", "creator_pn", "phone_number", "lid",
  "admin", "inviter", "author", "val"
]

proc writeNodeJidAware(w: WaBinaryWriter, node: WaBinaryNode) =
  if node == nil:
    return
  let numAttrs = node.attrs.len
  let hasContent = node.content.len > 0 or node.children.len > 0 or node.textContent.len > 0
  w.writeListStart(1 + 2 * numAttrs + (if hasContent: 1 else: 0))
  w.writeString(node.tag)
  for key, value in node.attrs:
    w.writeString(key)
    if key in JidAttrKeys and '@' notin value and value in BareJidServers:
      w.writeJidPair("", value)
    elif key in JidAttrKeys:
      w.writeString(value)
    elif '@' in value:
      # Non-JID attributes (subject, text, …) must never be JID-encoded.
      w.writeStringRaw(value)
    else:
      w.writeString(value)
  if node.children.len > 0:
    w.writeListStart(node.children.len)
    for child in node.children:
      writeNodeJidAware(w, child)
  elif node.content.len > 0:
    w.writeByteLength(node.content.len)
    w.writeBytes(node.content)
  elif node.textContent.len > 0:
    # Node text content is opaque bytes; never run it through the JID/token
    # encoder (an e-mail address or any '@' text would become a JID_PAIR).
    w.writeStringRaw(node.textContent)

proc encodeNodeJidAware(node: WaBinaryNode): seq[byte] =
  let w = newWriter(256)
  w.writeByte(0)
  writeNodeJidAware(w, node)
  w.getOutput()

# ---------------- protobuf JSON ----------------

proc decodeProtobuf(schema: ProtoSchema, j: JsonNode): JsonNode =
  if not j.hasKey("type") or not j.hasKey("data"):
    raise newException(ValueError, "decode protobuf expects {type,data}")
  let typ = j["type"].getStr()
  if not schema.hasKey(typ):
    raise newException(ValueError, "unknown protobuf type: " & typ)
  let msg = wa_proto.decode(fromB64(j["data"].getStr()))
  var fields = newJObject()
  for f in msg.fields:
    let name = fieldName(schema, typ, "field_" & $f.fieldNumber)
    var value: JsonNode
    case f.wireType
    of pftVarint:
      if f.varintVal <= uint64(high(int64)):
        value = %*{"wire": "varint", "value": f.varintVal.int64}
      else:
        value = %*{"wire": "varint", "value": $f.varintVal}
    of pftLenDelim:
      value = %*{"wire": "bytes", "value": toB64(f.bytesVal)}
    of pft64Bit:
      value = %*{"wire": "fixed64", "value": $f.varintVal}
    of pft32Bit:
      value = %*{"wire": "fixed32", "value": $f.varintVal}
    # Resolve the actual schema name when the field is unknown above.
    var resolved = name
    for sf in schema[typ]:
      if sf.number == f.fieldNumber:
        resolved = sf.name
        break
    if not fields.hasKey(resolved):
      fields[resolved] = value
    else:
      var arr: JsonNode
      if fields[resolved].kind == JArray:
        arr = fields[resolved]
      else:
        arr = newJArray()
        arr.add(fields[resolved])
        fields[resolved] = arr
      arr.add(value)
  result = %*{"type": typ, "fields": fields}

proc encodeProtobuf(schema: ProtoSchema, j: JsonNode): seq[byte] =
  if not j.hasKey("type") or not j.hasKey("fields"):
    raise newException(ValueError, "encode protobuf expects {type,fields}")
  let typ = j["type"].getStr()
  if not schema.hasKey(typ):
    raise newException(ValueError, "unknown protobuf type: " & typ)
  if j["fields"].kind != JObject:
    raise newException(ValueError, "fields must be an object")
  let msg = newProtoMessage()
  for name, raw in j["fields"]:
    let number = fieldNumber(schema, typ, name)
    if number < 0:
      raise newException(ValueError, "unknown field " & name & " in " & typ)
    var entries: seq[JsonNode] = @[]
    if raw.kind == JArray:
      for e in raw: entries.add(e)
    else:
      entries.add(raw)
    for entry in entries:
      if entry.kind != JObject or not entry.hasKey("wire"):
        raise newException(ValueError, "field value must be {wire,...}")
      let wire = entry["wire"].getStr()
      case wire
      of "varint":
        var v: uint64
        if entry["value"].kind == JString: v = parseBiggestUInt(entry["value"].getStr())
        else: v = uint64(entry["value"].getBiggestInt())
        msg.fields.add(ProtoField(fieldNumber: number, wireType: pftVarint, varintVal: v))
      of "bytes", "string":
        let b = fromB64(entry["value"].getStr())
        msg.fields.add(ProtoField(fieldNumber: number, wireType: pftLenDelim, bytesVal: b))
      of "fixed64":
        var v: uint64
        if entry["value"].kind == JString: v = parseBiggestUInt(entry["value"].getStr())
        else: v = uint64(entry["value"].getBiggestInt())
        msg.fields.add(ProtoField(fieldNumber: number, wireType: pft64Bit, varintVal: v))
      of "fixed32":
        var v: uint64
        if entry["value"].kind == JString: v = parseBiggestUInt(entry["value"].getStr())
        else: v = uint64(entry["value"].getBiggestInt())
        msg.fields.add(ProtoField(fieldNumber: number, wireType: pft32Bit, varintVal: v))
      else:
        raise newException(ValueError, "unknown wire type: " & wire)
  result = wa_proto.encode(msg)

# ---------------- framing ----------------

proc readExact(n: int): seq[byte] =
  result = newSeq[byte](n)
  var off = 0
  while off < n:
    let got = stdin.readBuffer(addr result[off], n - off)
    if got <= 0:
      return @[]
    off += got

proc writePacket(status: byte, reqId: uint32, payload: seq[byte]) =
  let length = uint32(5 + payload.len)
  var head: array[4, byte]
  head[0] = byte((length shr 24) and 0xFF)
  head[1] = byte((length shr 16) and 0xFF)
  head[2] = byte((length shr 8) and 0xFF)
  head[3] = byte(length and 0xFF)
  discard stdout.writeBuffer(addr head[0], 4)
  var env = newSeq[byte](5 + payload.len)
  env[0] = status
  env[1] = byte((reqId shr 24) and 0xFF)
  env[2] = byte((reqId shr 16) and 0xFF)
  env[3] = byte((reqId shr 8) and 0xFF)
  env[4] = byte(reqId and 0xFF)
  if payload.len > 0:
    copyMem(addr env[5], unsafeAddr payload[0], payload.len)
  discard stdout.writeBuffer(addr env[0], env.len)
  flushFile(stdout)

proc main() =
  let schema = buildSchema()
  while true:
    let lenBytes = readExact(4)
    if lenBytes.len == 0:
      break
    let length = (int(lenBytes[0]) shl 24) or (int(lenBytes[1]) shl 16) or
                 (int(lenBytes[2]) shl 8) or int(lenBytes[3])
    if length < 5 or length > MaxFrame:
      stderr.writeLine("invalid frame length: " & $length)
      quit(2)
    let body = readExact(length)
    if body.len < length:
      break
    let cmd = body[0]
    let reqId = (uint32(body[1]) shl 24) or (uint32(body[2]) shl 16) or
                (uint32(body[3]) shl 8) or uint32(body[4])
    let payload = if length > 5: body[5 .. ^1] else: @[]
    try:
      var outBytes: seq[byte] = @[]
      case cmd
      of CmdDecodeNode:
        let node = wa_decoder.decode(payload)
        outBytes = cast[seq[byte]]($nodeToJson(node))
      of CmdEncodeNode:
        let j = parseJson(cast[string](payload))
        outBytes = encodeNodeJidAware(jsonToNode(j))
      of CmdDecodeProto:
        let j = parseJson(cast[string](payload))
        outBytes = cast[seq[byte]]($decodeProtobuf(schema, j))
      of CmdEncodeProto:
        let j = parseJson(cast[string](payload))
        outBytes = encodeProtobuf(schema, j)
      of CmdSignXEdDSA:
        let j = parseJson(cast[string](payload))
        let priv = fromB64(j["private_key"].getStr())
        let msg = fromB64(j["message"].getStr())
        outBytes = curveSign(priv, msg)
      of CmdVerifyXEdDSA:
        let j = parseJson(cast[string](payload))
        let pub = fromB64(j["public_key"].getStr())
        let msg = fromB64(j["message"].getStr())
        let sig = fromB64(j["signature"].getStr())
        let ok = curveVerify(pub, msg, sig)
        outBytes = cast[seq[byte]](if ok: "ok" else: "fail")
      of CmdMlkem512Keygen:
        let (ek, dk) = mlkemKeygen()
        # 1632-byte dk followed by 800-byte ek
        outBytes = dk & ek
      of CmdMlkem512Decap:
        if payload.len != 1632 + 768:
          raise newException(ValueError, "mlkem decap expects dk(1632)||ct(768)")
        outBytes = mlkemDecaps(payload[0 .. 1631], payload[1632 .. ^1])
      of CmdEd25519BaseScalar:
        let s = fromB64(parseJson(cast[string](payload))["scalar"].getStr())
        if s.len != 32:
          raise newException(ValueError, "scalar must be 32 bytes")
        var q = newSeq[byte](32)
        if sodiumBaseScalar(addr q[0], unsafeAddr s[0]) != 0:
          raise newException(ValueError, "base scalarmult failed")
        outBytes = q
      of CmdEd25519ScalarMult:
        let j = parseJson(cast[string](payload))
        let s = fromB64(j["scalar"].getStr())
        let p = fromB64(j["point"].getStr())
        if s.len != 32 or p.len != 32:
          raise newException(ValueError, "scalar and point must be 32 bytes")
        var q = newSeq[byte](32)
        if sodiumScalarMult(addr q[0], unsafeAddr s[0], unsafeAddr p[0]) != 0:
          raise newException(ValueError, "point scalarmult failed")
        outBytes = q
      else:
        raise newException(ValueError, "unknown command: " & $cmd)
      writePacket(0'u8, reqId, outBytes)
    except CatchableError as e:
      let msg = cast[seq[byte]](e.msg)
      writePacket(1'u8, reqId, msg)
    except Defect as e:
      let msg = cast[seq[byte]]("defect: " & e.msg)
      writePacket(1'u8, reqId, msg)

main()
