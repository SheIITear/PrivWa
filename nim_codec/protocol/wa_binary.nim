## Binary protocol types and constants.
## Token dictionaries (DICT_VERSION=3) live in `wa_tokens.nim`.
## Wire encoding/decoding: tokens, nibble/hex packed strings, JIDs.
## Example node: <iq id="1" type="get" xmlns="w:p"><ping/></iq>
##   encoded: 00 00 F8 01 00 F7 00 00 ... (dictionary tokens + attributes)

import std/[tables, strutils, macros]
import wa_tokens

export wa_tokens

type
  ## JID domain types: {WHATSAPP:0, LID:1, HOSTED:128, HOSTED_LID:129}
  JidDomainType* = enum
    jdtWhatsApp = 0       ## Standard @s.whatsapp.net
    jdtLid = 1            ## Linked Identity @lid
    jdtHosted = 128       ## Hosted/Interop
    jdtHostedLid = 129    ## Hosted LID

  ## JID structure types: JID=0, JID_U=1, FB=3, INTEROP=4
  JidType* = enum
    jtJid = 0             ## Basic JID
    jtJidU = 1            ## JID with user (also JID_AD)
    jtJidFb = 3           ## Facebook JID
    jtJidInterop = 4      ## Interop JID (Messenger/IG)

  WaBinaryNode* = ref object
    tag*: string
    attrs*: OrderedTable[string, string]
    content*: seq[byte]        ## Raw binary content
    children*: seq[WaBinaryNode]
    textContent*: string       ## Text content if any

  JID* = object
    user*: string
    server*: string
    device*: uint8
    agent*: uint8             ## Agent ID for multi-device
    domainType*: JidDomainType
    jidType*: JidType
    isLid*: bool              ## Whether this is a LID JID
    rawId*: string            ## Original raw ID if FB/interop

  ## Bidirectional LID - PN mapping
  LidMapping* = object
    lidJid*: string           ## LID JID string (user@lid)
    pnJid*: string            ## Phone number JID (user@s.whatsapp.net)
    verified*: bool

const
  ## Server domains
  ServerWhatsApp* = "s.whatsapp.net"
  ServerGroup* = "g.us"
  ServerBroadcast* = "broadcast"
  ServerLid* = "lid"
  ServerHosted* = "hosted"
  ServerHostedLid* = "hosted.lid"
  ServerNewsletter* = "newsletter"
  ServerStatusBroadcast* = "status@broadcast"

  # Binary node type tags: LIST_EMPTY=0, STREAM_END=2, BINARY_8=252, ...
  ListEmpty* = 0'u8
  StreamEnd* = 2'u8
  DictionaryTag0* = 236'u8  ## DICTIONARY_0
  DictionaryTag1* = 237'u8  ## DICTIONARY_1
  DictionaryTag2* = 238'u8  ## DICTIONARY_2
  DictionaryTag3* = 239'u8  ## DICTIONARY_3
  InteropJidTag* = 245'u8   ## INTEROP_JID
  FbJidTag* = 246'u8        ## FB_JID
  BinaryTagJidAD* = 247'u8  ## AD_JID (with agent/device)
  ListTag8* = 248'u8        ## LIST_8
  ListTag16* = 249'u8       ## LIST_16
  BinaryTagJidPair* = 250'u8 ## JID_PAIR
  BinaryTagHex* = 251'u8    ## HEX_8
  BinaryTag8* = 252'u8      ## BINARY_8
  BinaryTag20* = 253'u8     ## BINARY_20
  BinaryTag32* = 254'u8     ## BINARY_32
  BinaryTagNibble* = 255'u8 ## NIBBLE_8
  PackedMax* = 127'u8

  DictionaryTags* = [DictionaryTag0, DictionaryTag1, DictionaryTag2, DictionaryTag3]

  ## Servers that can be encoded as AD_JID (tag 247)
  AdJidServers* = [ServerWhatsApp, ServerLid, ServerHosted, ServerHostedLid]


proc newWaBinaryNode*(tag: string,
                      attrs: OrderedTable[string, string] = initOrderedTable[string, string](),
                      children: seq[WaBinaryNode] = @[]): WaBinaryNode {.inline.} =
  WaBinaryNode(tag: tag, attrs: attrs, children: children)

proc newNode*(tag: string,
              attrs: OrderedTable[string, string] = initOrderedTable[string, string](),
              children: seq[WaBinaryNode] = @[]): WaBinaryNode {.inline.} =
  newWaBinaryNode(tag, attrs, children)

proc newNode*(tag: string, attrs: OrderedTable[string, string],
              content: seq[byte]): WaBinaryNode {.inline.} =
  WaBinaryNode(tag: tag, attrs: attrs, content: content)

proc newNode*(tag: string, attrs: OrderedTable[string, string],
              textContent: string): WaBinaryNode {.inline.} =
  WaBinaryNode(tag: tag, attrs: attrs, textContent: textContent)

macro attrs*(pairs: varargs[untyped]): untyped =
  ## Compile-time helper for constructing an OrderedTable of string attributes:
  ##   attrs({"xmlns": "w:stats", "type": "set"})
  ## Attribute keys/values are folded into direct `add` calls at compile time.
  doAssert pairs.len == 1 and pairs[0].kind == nnkTableConstr,
    "attrs expects a table literal, e.g. attrs({\"type\": \"get\"})"
  var body = newNimNode(nnkStmtList)
  var varSec = newNimNode(nnkVarSection)
  var decl = newNimNode(nnkIdentDefs)
  decl.add(newIdentNode("t"))
  decl.add(newEmptyNode())
  decl.add(newCall(newNimNode(nnkBracketExpr).add(
    bindSym("initOrderedTable"), newIdentNode("string"), newIdentNode("string"))))
  varSec.add(decl)
  body.add(varSec)
  let setOp = bindSym("[]=")
  for pair in pairs[0]:
    doAssert pair.kind == nnkExprColonExpr, "attrs expects key: value pairs"
    body.add(newCall(setOp, newIdentNode("t"),
                     newLit(pair[0].strVal), pair[1]))
  body.add(newIdentNode("t"))
  # Wrap in a block expression so `attrs({...})` composes anywhere an
  # OrderedTable expression is expected.
  result = newNimNode(nnkBlockExpr)
  result.add(newEmptyNode())
  result.add(body)

macro node*(tag: string, attrsTable: untyped = initOrderedTable[string, string](),
            content: untyped = @[]): WaBinaryNode =
  ## Compile-time helper to build a WaBinaryNode concisely:
  ##   node("iq", attrs({"type": "get", "xmlns": "w:stats"}), @[child])
  ##   node("add", attrs({"t": "12345"}), "payload")   # text content
  ##   node("enc", attrs({"v": "2"}), @[1'u8, 2, 3])   # binary content
  if content.kind == nnkStrLit:
    result = quote do:
      newNode(`tag`, `attrsTable`, `content`)
  elif (content.kind == nnkPrefix and content[0].repr == "@" and
        content[1].kind == nnkBracket and content[1].len > 0 and
        content[1][0].kind in {nnkIntLit, nnkCharLit, nnkPar}) or
       (content.kind == nnkCall and content[0].kind == nnkBracketExpr and
        content[0][0].repr == "newSeq"):
    # @[byte...] or newSeq[byte](n) -> binary content
    result = quote do:
      newNode(`tag`, `attrsTable`, `content`)
  else:
    result = quote do:
      newWaBinaryNode(`tag`, `attrsTable`, `content`)

proc domainTypeFromServer*(server: string): JidDomainType {.inline.} =
  case server
  of ServerLid, ServerHostedLid: jdtLid
  else: jdtWhatsApp

proc serverFromDomainType*(dt: JidDomainType): string {.inline.} =
  case dt
  of jdtLid, jdtHostedLid: ServerLid
  of jdtWhatsApp, jdtHosted: ServerWhatsApp

proc createJidAD*(user: string, agent: uint8 = 0,
                   device: uint8 = 0,
                   domainType: JidDomainType = jdtWhatsApp): JID =
  JID(
    user: user,
    server: if domainType == jdtLid: ServerLid else: ServerWhatsApp,
    device: device,
    agent: agent,
    domainType: domainType,
    jidType: jtJidU,
    isLid: domainType == jdtLid or domainType == jdtHostedLid,
  )

proc createLidJid*(lidUser: string, device: uint8 = 0): JID =
  JID(
    user: lidUser,
    server: ServerLid,
    device: device,
    agent: 0,
    domainType: jdtLid,
    jidType: jtJidU,
    isLid: true,
  )

proc createGroupJid*(groupId: string): JID =
  JID(user: groupId, server: ServerGroup, domainType: jdtWhatsApp, jidType: jtJid)

proc createNewsletterJid*(newsletterId: string): JID =
  JID(user: newsletterId, server: ServerNewsletter, domainType: jdtWhatsApp, jidType: jtJid)

proc parseJid*(jidStr: string): JID =
  ## Parse a JID string. Handles PN, AD with device, LID, group, newsletter,
  ## hosted, hosted.lid, FB and interop JIDs.
  let atIdx = jidStr.find('@')
  if atIdx < 0:
    return JID(user: jidStr, server: ServerWhatsApp)
  let userPart = jidStr[0 ..< atIdx]
  let server = jidStr[atIdx + 1 .. ^1]
  let isLidDomain = server == ServerLid or server == ServerHostedLid

  let colonIdx = userPart.find(':')
  if colonIdx < 0:
    return JID(
      user: userPart,
      server: server,
      domainType: domainTypeFromServer(server),
      jidType: jtJid,
      isLid: isLidDomain,
    )

  let userWithAgent = userPart[0 ..< colonIdx]
  let deviceStr = userPart[colonIdx + 1 .. ^1]
  var user: string
  var agent: uint8 = 0
  let underscoreIdx = userWithAgent.find('_')
  if underscoreIdx >= 0:
    user = userWithAgent[0 ..< underscoreIdx]
    let agentStr = userWithAgent[underscoreIdx + 1 .. ^1]
    if agentStr.len > 0:
      agent = uint8(parseInt(agentStr))
  else:
    user = userWithAgent

  let device = if deviceStr.len > 0: uint8(parseInt(deviceStr)) else: 0'u8
  result = JID(
    user: user,
    server: server,
    device: device,
    agent: agent,
    domainType: domainTypeFromServer(server),
    jidType: jtJidU,
    isLid: isLidDomain,
  )

proc `$`*(jid: JID): string =
  var userPart = jid.user
  if jid.device > 0 or jid.agent > 0:
    if jid.agent > 0:
      userPart.add('_')
      userPart.add($jid.agent)
    userPart.add(':')
    userPart.add($jid.device)
  result = userPart & "@" & jid.server

proc isGroup*(jid: JID): bool = jid.server == ServerGroup
proc isDM*(jid: JID): bool = jid.server == ServerWhatsApp
proc isLidJid*(jid: JID): bool = jid.isLid or jid.server == ServerLid
proc isNewsletter*(jid: JID): bool = jid.server == ServerNewsletter
proc isBroadcast*(jid: JID): bool = jid.server == ServerBroadcast
proc isStatusBroadcast*(jid: JID): bool =
  jid.user == "status" and jid.server == ServerBroadcast

proc toPhoneJid*(jid: JID): JID =
  JID(
    user: jid.user,
    server: if jid.isLid: ServerLid else: ServerWhatsApp,
    domainType: jid.domainType,
    jidType: jtJid,
  )

proc isAD*(jid: JID): bool =
  jid.device > 0 or jid.agent > 0 or jid.jidType == jtJidU

proc bytesToHex*(data: openArray[byte]): string =
  const hexChars = "0123456789abcdef"
  result = newStringOfCap(data.len * 2)
  for b in data:
    result.add(hexChars[int(b shr 4)])
    result.add(hexChars[int(b and 0xF)])

proc formatNode*(node: WaBinaryNode, indent: int = 0): string =
  ## Format a WaBinaryNode as XML-like string for debug logging
  if node == nil:
    return "<nil/>"
  let pad = "  ".repeat(indent)
  result = pad & "<" & node.tag
  for key, val in node.attrs:
    result.add(" " & key & "=\"" & val & "\"")
  let hasContent = node.content.len > 0 or node.textContent.len > 0
  let hasChildren = node.children.len > 0
  if not hasContent and not hasChildren:
    result.add("/>\n")
  else:
    result.add(">\n")
    if node.content.len > 0:
      let preview = if node.content.len <= 64:
        bytesToHex(node.content)
      else:
        bytesToHex(node.content[0..<32]) & "...(" & $node.content.len & " bytes)"
      result.add(pad & "  [binary:" & preview & "]\n")
    if node.textContent.len > 0:
      result.add(pad & "  " & node.textContent & "\n")
    for child in node.children:
      result.add(formatNode(child, indent + 1))
    result.add(pad & "</" & node.tag & ">\n")
