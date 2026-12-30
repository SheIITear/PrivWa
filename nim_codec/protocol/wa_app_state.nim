## App State Sync / LTHash anti-tampering.
##
## Scheme:
##   - HKDF-SHA256 with zero-salt (32 zero bytes) throughout.
##   - key expansion: info="WhatsApp Mutation Keys", 160 bytes -> 5 sub-keys.
##   - LTHash: 128-byte accumulator as 64 little-endian u16 lanes with
##     wrapping add/subtract; per-item delta = HKDF(item, "WhatsApp Patch Integrity", 128).
##   - content/index MAC: HMAC-SHA512(valueMacKey, op || keyId || data || uint64BE(len(keyId)+1))[0..32]
##   - snapshot MAC: HMAC-SHA256(snapshotMacKey, hash || version64 || name)
##   - patch MAC: HMAC-SHA256(patchMacKey, snapshotMac || valueMacTail(each) || version64 || name)
##     where version64 = 8 zero bytes with (version mod 2^32) BE in the low 4.

import std/sequtils
import ../crypto/noise

export noise

const
  AppStateKeyInfo* = "WhatsApp Mutation Keys"
  PatchIntegrityInfo* = "WhatsApp Patch Integrity"
  LtHashSize* = 128
  AppStateOpSet* = 1'u8
  AppStateOpRemove* = 2'u8

type
  AppStateKeys* = object
    indexKey*: seq[byte]
    valueEncryptionKey*: seq[byte]
    valueMacKey*: seq[byte]
    snapshotMacKey*: seq[byte]
    patchMacKey*: seq[byte]

  LtHashState* = ref object
    hash*: array[LtHashSize, byte]
    version*: uint64

proc newLtHashState*(): LtHashState =
  LtHashState(hash: array[LtHashSize, byte].default, version: 0)

proc expandAppStateKeys*(keyData: openArray[byte]): AppStateKeys =
  ## Expand 32-byte master app-state key into 5×32-byte sub-keys.
  if keyData.len == 0:
    raise newException(ValueError, "empty app-state key data")
  let okm = hkdf(salt = newSeq[byte](32), ikm = keyData,
                 info = cast[seq[byte]](AppStateKeyInfo), length = 160)
  AppStateKeys(
    indexKey: okm[0 ..< 32],
    valueEncryptionKey: okm[32 ..< 64],
    valueMacKey: okm[64 ..< 96],
    snapshotMacKey: okm[96 ..< 128],
    patchMacKey: okm[128 ..< 160],
  )

proc ltHashDelta*(item: openArray[byte]): array[LtHashSize, byte] =
  ## HKDF-SHA256(item, "WhatsApp Patch Integrity", 128) -> 128-byte delta.
  let expanded = hkdf(salt = newSeq[byte](32), ikm = item,
                 info = cast[seq[byte]](PatchIntegrityInfo), length = LtHashSize)
  for i in 0..<LtHashSize:
    result[i] = expanded[i]

proc applyLtHashLane*(hash: var array[LtHashSize, byte],
                      delta: array[LtHashSize, byte], subtract: bool) =
  ## Pointwise wrapping add/subtract over 64 little-endian u16 lanes.
  for off in countup(0, LtHashSize - 2, 2):
    let x = uint16(hash[off]) or (uint16(hash[off + 1]) shl 8)
    let y = uint16(delta[off]) or (uint16(delta[off + 1]) shl 8)
    let z = if subtract: x - y else: x + y
    hash[off] = byte(z and 0xFF)
    hash[off + 1] = byte(z shr 8)

proc ltHashSubtractThenAdd*(base: array[LtHashSize, byte],
                            subtract: seq[seq[byte]],
                            add: seq[seq[byte]]): array[LtHashSize, byte] =
  result = base
  for item in subtract:
    applyLtHashLane(result, ltHashDelta(item), true)
  for item in add:
    applyLtHashLane(result, ltHashDelta(item), false)

proc hmacSha512*(key: openArray[byte], data: openArray[byte]): array[64, byte] =
  ## HMAC-SHA512 via OpenSSL single-pass HMAC().
  proc HMAC(evpMd: pointer, key: pointer, keyLen: cint, data: pointer,
            dataLen: csize_t, md: ptr byte, mdLen: ptr cuint): ptr byte
    {.importc, header: "<openssl/hmac.h>".}
  proc EVP_sha512(): pointer {.importc, header: "<openssl/evp.h>".}
  var mdLen = cuint(64)
  let keyPtr = if key.len > 0: unsafeAddr key[0] else: nil
  let dataPtr = if data.len > 0: unsafeAddr data[0] else: nil
  let hmacOut = HMAC(EVP_sha512(), keyPtr, key.len.cint, dataPtr, csize_t(data.len),
                 addr result[0], addr mdLen)
  if hmacOut == nil:
    raise newException(CatchableError, "HMAC-SHA512 failed")

proc versionTo64BitNetworkOrder*(version: uint64): array[8, byte] =
  ## to64BitNetworkOrder: 8 zero bytes with (version mod 2^32) BE in the low 4 bytes.
  ## Example version=1 -> 00 00 00 00 00 00 00 01
  let v = uint32(version and 0xFFFF_FFFF'u64)
  result[4] = byte(v shr 24)
  result[5] = byte((v shr 16) and 0xFF)
  result[6] = byte((v shr 8) and 0xFF)
  result[7] = byte(v and 0xFF)

proc generateSnapshotMac*(ltHash: array[LtHashSize, byte], version: uint64,
                          name: string, snapshotMacKey: openArray[byte]): seq[byte] =
  ## HMAC-SHA256(snapshotMacKey, ltHash || version64 || name)
  var payload = newSeqOfCap[byte](LtHashSize + 8 + name.len)
  payload.add(ltHash)
  payload.add(versionTo64BitNetworkOrder(version))
  payload.add(cast[seq[byte]](name))
  hmacSha256(snapshotMacKey, payload).toSeq

proc valueMacTail*(blob: openArray[byte]): seq[byte] =
  ## Official value-mac tail rule: last 32 bytes when len>=32, else
  ## slice(max(0, 2*len - 32)) for short blobs.
  let start = if blob.len >= 32: blob.len - 32
              else: max(0, 2 * blob.len - 32)
  blob[start .. ^1].toSeq

proc generatePatchMac*(snapshotMac: openArray[byte],
                       valueBlobs: seq[seq[byte]],
                       name: string, version: uint64,
                       patchMacKey: openArray[byte]): seq[byte] =
  ## HMAC-SHA256(patchMacKey, snapshotMac || valueMacTail(each) || version64 || name)
  var payload: seq[byte] = @[]
  payload.add(snapshotMac)
  for blob in valueBlobs:
    payload.add(valueMacTail(blob))
  payload.add(versionTo64BitNetworkOrder(version))
  payload.add(cast[seq[byte]](name))
  hmacSha256(patchMacKey, payload).toSeq

proc generateContentMac*(operation: uint8, data: openArray[byte],
                         keyId: openArray[byte], valueMacKey: openArray[byte]): seq[byte] =
  ## HMAC-SHA512 over op || keyId || data || uint64BE(len(keyId)+1), first 32 bytes.
  var payload = newSeqOfCap[byte](1 + keyId.len + data.len + 8)
  payload.add(operation)
  payload.add(keyId)
  payload.add(data)
  let keyDataLen = uint64(keyId.len + 1)
  for i in countdown(7, 0):
    payload.add(byte((keyDataLen shr (i * 8)) and 0xFF))
  # OpenSSL HMAC-SHA512
  let full = hmacSha512(valueMacKey, payload)
  full[0 ..< 32]

proc generateIndexMac*(indexKey: openArray[byte], indexBytes: openArray[byte]): seq[byte] =
  ## HMAC-SHA256(indexKey, indexBytes) — app-state record index MAC.
  hmacSha256(indexKey, indexBytes).toSeq

proc hmacSha256Bytes*(key, data: openArray[byte]): seq[byte] {.inline.} =
  hmacSha256(key, data).toSeq

# AES-256-CBC (IV prefixed) used for app-state value blobs:
#   blob = IV(16) || AES-256-CBC-PKCS7(valueEncryptionKey, plaintext)
type
  AppStateEvpCtx = object

proc appEvpNew(): ptr AppStateEvpCtx {.importc: "EVP_CIPHER_CTX_new", header: "<openssl/evp.h>".}
proc appEvpFree(ctx: ptr AppStateEvpCtx) {.importc: "EVP_CIPHER_CTX_free", header: "<openssl/evp.h>".}
proc appEvpAes256Cbc(): pointer {.importc: "EVP_aes_256_cbc", header: "<openssl/evp.h>".}
proc appEvpEncryptInit(ctx: ptr AppStateEvpCtx, cipher: pointer, impl: pointer,
                       key, iv: ptr byte): cint {.importc: "EVP_EncryptInit_ex", header: "<openssl/evp.h>".}
proc appEvpEncryptUpdate(ctx: ptr AppStateEvpCtx, outBuf: ptr byte, outLen: ptr cint,
                         inBuf: ptr byte, inLen: cint): cint {.importc: "EVP_EncryptUpdate", header: "<openssl/evp.h>".}
proc appEvpEncryptFinal(ctx: ptr AppStateEvpCtx, outBuf: ptr byte, outLen: ptr cint): cint
  {.importc: "EVP_EncryptFinal_ex", header: "<openssl/evp.h>".}
proc appEvpDecryptInit(ctx: ptr AppStateEvpCtx, cipher: pointer, impl: pointer,
                       key, iv: ptr byte): cint {.importc: "EVP_DecryptInit_ex", header: "<openssl/evp.h>".}
proc appEvpDecryptUpdate(ctx: ptr AppStateEvpCtx, outBuf: ptr byte, outLen: ptr cint,
                         inBuf: ptr byte, inLen: cint): cint {.importc: "EVP_DecryptUpdate", header: "<openssl/evp.h>".}
proc appEvpDecryptFinal(ctx: ptr AppStateEvpCtx, outBuf: ptr byte, outLen: ptr cint): cint
  {.importc: "EVP_DecryptFinal_ex", header: "<openssl/evp.h>".}

proc aesCbcEncryptIvPrefixed*(key: openArray[byte], plaintext: openArray[byte],
                              iv: array[16, byte]): seq[byte] =
  ## AES-256-CBC with PKCS#7 padding, IV prefixed to output (WA app-state value blob).
  if key.len != 32:
    raise newException(ValueError, "app-state valueEncryptionKey must be 32 bytes")
  let ctx = appEvpNew()
  if ctx == nil:
    raise newException(CatchableError, "failed to allocate AES context")
  defer: appEvpFree(ctx)
  result = newSeq[byte](16 + plaintext.len + 32)
  copyMem(addr result[0], unsafeAddr iv[0], 16)
  var outLen1: cint = 0
  var outLen2: cint = 0
  if appEvpEncryptInit(ctx, appEvpAes256Cbc(), nil, unsafeAddr key[0], unsafeAddr iv[0]) != 1:
    raise newException(CatchableError, "app-state AES encrypt init failed")
  if plaintext.len > 0 and appEvpEncryptUpdate(ctx, addr result[16], addr outLen1,
      unsafeAddr plaintext[0], plaintext.len.cint) != 1:
    raise newException(CatchableError, "app-state AES encrypt update failed")
  if appEvpEncryptFinal(ctx, addr result[16 + outLen1], addr outLen2) != 1:
    raise newException(CatchableError, "app-state AES encrypt final failed")
  result.setLen(16 + outLen1 + outLen2)

proc aesCbcDecryptIvPrefixed*(key: openArray[byte], data: openArray[byte]): seq[byte] =
  ## Decrypt IV-prefixed AES-256-CBC app-state value blob.
  if key.len != 32:
    raise newException(ValueError, "app-state valueEncryptionKey must be 32 bytes")
  if data.len < 16 + 16 or (data.len - 16) mod 16 != 0:
    raise newException(ValueError, "app-state value blob too short or not block-aligned")
  let ctx = appEvpNew()
  if ctx == nil:
    raise newException(CatchableError, "failed to allocate AES context")
  defer: appEvpFree(ctx)
  let iv = unsafeAddr data[0]
  let ctLen = data.len - 16
  result = newSeq[byte](ctLen + 16)
  var outLen1: cint = 0
  var outLen2: cint = 0
  if appEvpDecryptInit(ctx, appEvpAes256Cbc(), nil, unsafeAddr key[0], iv) != 1:
    raise newException(CatchableError, "app-state AES decrypt init failed")
  if appEvpDecryptUpdate(ctx, addr result[0], addr outLen1,
      unsafeAddr data[16], ctLen.cint) != 1:
    raise newException(CatchableError, "app-state AES decrypt update failed")
  if appEvpDecryptFinal(ctx, addr result[outLen1], addr outLen2) != 1:
    raise newException(CatchableError, "app-state AES decrypt final failed")
  result.setLen(outLen1 + outLen2)

