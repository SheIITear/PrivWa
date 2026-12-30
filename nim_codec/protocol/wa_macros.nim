## Compile-time macros for the Nim client.
##
## Purpose: replace hand-written if/elif chains and magic field numbers with
## compile-time-generated O(1) `case` dispatch (Nim compiles dense integer
## `case` to a jump table / binary search rather than a linear chain).
##
## All field numbers are resolved via `protoFieldImpl` at compile time from
## `wa_proto_schema`, keeping dispatch 1:1 with the protobuf schema.

import std/macros
import wa_proto_schema

export wa_proto_schema

macro protoCase*(fieldExpr: untyped, body: untyped): untyped =
  ## Transform a `case` statement whose of-branches are ("Message", "field")
  ## string tuples into a compile-time integer `case` on `fieldExpr`.
  ## Field numbers are constant-folded via `protoFieldImpl` so Nim emits an
  ## optimal jump table and unknown fields are a compile-time error.
  ##
  ## Example:
  ##   protoCase(msg.contentField(), case msg.contentField():
  ##     of ("Message", "conversation"): handleText(msg)
  ##     of ("Message", "imageMessage"): handleImage(msg)
  ##     else: handleUnknown(msg))
  doAssert body.kind == nnkCaseStmt, "protoCase expects a `case` statement"
  var caseStmt = newNimNode(nnkCaseStmt)
  caseStmt.add(fieldExpr)
  for i in 1 ..< body.len:
    let br = body[i]
    if br.kind == nnkElse:
      caseStmt.add(br)
      continue
    doAssert br.kind == nnkOfBranch and br[0].kind == nnkTupleConstr and br[0].len == 2,
      "protoCase branch must be: of (\"Message\", \"fieldName\"):"
    let num = protoFieldImpl(br[0][0].strVal, br[0][1].strVal)
    let newBr = newNimNode(nnkOfBranch)
    newBr.add(newLit(num))
    newBr.add(br[1])
    caseStmt.add(newBr)
  result = caseStmt

macro enumToIntTable*(enumType: typed, tableName: untyped,
                      values: varargs[untyped]): untyped =
  ## Build a `const tableName: array[enumType, int]` from (enumIdent, intValue)
  ## pairs at compile time.
  var arr = newNimNode(nnkBracket)
  for v in values:
    doAssert v.kind == nnkTupleConstr and v.len == 2
    arr.add(v[1])
  let typ = newNimNode(nnkBracketExpr).add(newIdentNode("array"), enumType, newIdentNode("int"))
  result = quote do:
    const `tableName`: `typ` = `arr`

macro fieldNumbers*(msgName: static[string], fieldNames: static[seq[string]]): untyped =
  ## Compile-time constant array of field numbers for a given protobuf message.
  var br = newNimNode(nnkBracket)
  for fn in fieldNames:
    br.add(newLit(protoFieldImpl(msgName, fn)))
  result = br
