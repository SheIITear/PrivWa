## Media encryption / decryption.
##
## Wire format:
##   expanded = HKDF-SHA256(ikm=mediaKey, salt="", info=mediaHkdfInfo(type), 112)
##   iv        = expanded[0..16]
##   cipherKey = expanded[16..48]   (AES-256-CBC, PKCS#7 padded)
##   macKey    = expanded[48..80]   (HMAC-SHA256(iv || ciphertext)[0..10])
## Example HKDF info: image -> "WhatsApp Image Keys", video -> "WhatsApp Video Keys",
## audio -> "WhatsApp Audio Keys", document -> "WhatsApp Document Keys".
## MediaKeyMessage uses AES-256-CTR with the message key derived from the
## mediaKey's SHA-256 + per-message random bytes.

import std/sequtils
import ../crypto/noise

export noise

type
  MediaType* = enum
    mtImage, mtAudio, mtVideo, mtDocument, mtSticker, mtPtt, mtGif,
    mtAppState, mtMsgHistory

const
  MediaHkdfInfo*: array[MediaType, string] = [
    mtImage:      "WhatsApp Image Keys",
    mtAudio:      "WhatsApp Audio Keys",
    mtVideo:      "WhatsApp Video Keys",
    mtDocument:   "WhatsApp Document Keys",
    mtSticker:    "WhatsApp Image Keys",
    mtPtt:        "WhatsApp Audio Keys",
    mtGif:        "WhatsApp Video Keys",
    mtAppState:   "WhatsApp App State Keys",
    mtMsgHistory: "WhatsApp History Keys",
  ]
  MediaIvSize* = 16
  MediaMacSize* = 10
  MediaKeySize* = 32
  MediaChunkSize* = 1024 * 1024  # 1 MiB CBC chaining window

type
  MediaKeys* = object
    iv*: seq[byte]
    cipherKey*: seq[byte]
    macKey*: seq[byte]

# OpenSSL AES-256-CBC bindings (reuse cached EVP context style from noise.nim)
type
  EVP_CIPHER_CTX = object

proc EVP_CIPHER_CTX_new(): ptr EVP_CIPHER_CTX {.importc, header: "<openssl/evp.h>".}
proc EVP_CIPHER_CTX_free(ctx: ptr EVP_CIPHER_CTX) {.importc, header: "<openssl/evp.h>".}
proc EVP_aes_256_cbc(): pointer {.importc, header: "<openssl/evp.h>".}
proc EVP_EncryptInit_ex(ctx: ptr EVP_CIPHER_CTX, cipher: pointer, impl: pointer,
                        key: ptr byte, iv: ptr byte): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_EncryptUpdate(ctx: ptr EVP_CIPHER_CTX, outBuf: ptr byte, outLen: ptr cint,
                       inBuf: ptr byte, inLen: cint): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_EncryptFinal_ex(ctx: ptr EVP_CIPHER_CTX, outBuf: ptr byte,
                         outLen: ptr cint): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_DecryptInit_ex(ctx: ptr EVP_CIPHER_CTX, cipher: pointer, impl: pointer,
                        key: ptr byte, iv: ptr byte): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_DecryptUpdate(ctx: ptr EVP_CIPHER_CTX, outBuf: ptr byte, outLen: ptr cint,
                       inBuf: ptr byte, inLen: cint): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_DecryptFinal_ex(ctx: ptr EVP_CIPHER_CTX, outBuf: ptr byte,
                         outLen: ptr cint): cint {.importc, header: "<openssl/evp.h>".}

proc aesCbcEncryptChunk(plaintext: openArray[byte], key, iv: openArray[byte]): seq[byte] =
  let ctx = EVP_CIPHER_CTX_new()
  if ctx == nil: raise newException(CatchableError, "AES-CBC context allocation failed")
  defer: EVP_CIPHER_CTX_free(ctx)
  result = newSeq[byte](plaintext.len + MediaIvSize)
  var outLen = 0.cint
  var finalLen = 0.cint
  if EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nil, unsafeAddr key[0], unsafeAddr iv[0]) != 1:
    raise newException(CatchableError, "AES-CBC encrypt init failed")
  if plaintext.len > 0:
    if EVP_EncryptUpdate(ctx, addr result[0], addr outLen, unsafeAddr plaintext[0], plaintext.len.cint) != 1:
      raise newException(CatchableError, "AES-CBC encrypt failed")
  if EVP_EncryptFinal_ex(ctx, addr result[outLen], addr finalLen) != 1:
    raise newException(CatchableError, "AES-CBC final failed")
  result.setLen(outLen + finalLen)

proc aesCbcDecryptChunk(ciphertext: openArray[byte], key, iv: openArray[byte]): seq[byte] =
  if ciphertext.len == 0 or (ciphertext.len mod MediaIvSize) != 0:
    raise newException(ValueError, "invalid AES-CBC ciphertext length")
  let ctx = EVP_CIPHER_CTX_new()
  if ctx == nil: raise newException(CatchableError, "AES-CBC context allocation failed")
  defer: EVP_CIPHER_CTX_free(ctx)
  result = newSeq[byte](ciphertext.len)
  var outLen = 0.cint
  var finalLen = 0.cint
  if EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nil, unsafeAddr key[0], unsafeAddr iv[0]) != 1:
    raise newException(CatchableError, "AES-CBC decrypt init failed")
  if EVP_DecryptUpdate(ctx, addr result[0], addr outLen, unsafeAddr ciphertext[0], ciphertext.len.cint) != 1:
    raise newException(CatchableError, "AES-CBC decrypt failed")
  if EVP_DecryptFinal_ex(ctx, addr result[outLen], addr finalLen) != 1:
    raise newException(CatchableError, "AES-CBC final failed (bad padding/mac)")
  result.setLen(outLen + finalLen)

proc deriveMediaKeys*(mediaKey: openArray[byte], mediaType: MediaType): MediaKeys =
  ## HKDF-SHA256 expand mediaKey into iv/cipherKey/macKey (112 bytes total).
  if mediaKey.len == 0:
    raise newException(ValueError, "empty mediaKey")
  let expanded = hkdf(salt = @[], ikm = mediaKey,
                      info = cast[seq[byte]](MediaHkdfInfo[mediaType]), length = 112)
  MediaKeys(
    iv: expanded[0 ..< 16],
    cipherKey: expanded[16 ..< 48],
    macKey: expanded[48 ..< 80],
  )

proc mediaMac*(keys: MediaKeys, ciphertext: openArray[byte]): seq[byte] =
  ## HMAC-SHA256(iv || ciphertext) truncated to 10 bytes.
  var payload = newSeqOfCap[byte](keys.iv.len + ciphertext.len)
  payload.add(keys.iv)
  payload.add(ciphertext)
  let full = hmacSha256(keys.macKey, payload)
  full[0 ..< MediaMacSize].toSeq

proc encryptMedia*(plaintext: openArray[byte], mediaType: MediaType,
                   mediaKey: openArray[byte]): tuple[ciphertext, mac: seq[byte]] =
  ## Encrypt media data with WhatsApp's AES-256-CBC + chained-IV scheme.
  let keys = deriveMediaKeys(mediaKey, mediaType)
  var curIv = keys.iv
  var output: seq[byte] = @[]
  var offset = 0
  while offset < plaintext.len:
    let endPos = min(offset + MediaChunkSize, plaintext.len)
    let chunk = aesCbcEncryptChunk(plaintext[offset ..< endPos], keys.cipherKey, curIv)
    if chunk.len >= MediaIvSize:
      curIv = chunk[^MediaIvSize .. ^1]
    output.add(chunk)
    offset = endPos
  result = (ciphertext: output, mac: mediaMac(keys, output))

proc decryptMedia*(ciphertext: openArray[byte], mediaType: MediaType,
                   mediaKey: openArray[byte], mac: openArray[byte] = @[]): seq[byte] =
  ## Decrypt media data, verifying the 10-byte MAC when provided.
  let keys = deriveMediaKeys(mediaKey, mediaType)
  if mac.len > 0 and mac != mediaMac(keys, ciphertext):
    raise newException(ValueError, "media MAC mismatch")
  var curIv = keys.iv
  var output: seq[byte] = @[]
  var offset = 0
  while offset < ciphertext.len:
    let endPos = min(offset + MediaChunkSize + MediaIvSize, ciphertext.len)
    let chunk = aesCbcDecryptChunk(ciphertext[offset ..< endPos], keys.cipherKey, curIv)
    let raw = ciphertext[offset ..< endPos]
    if raw.len >= MediaIvSize:
      curIv = raw[^MediaIvSize .. ^1]
    output.add(chunk)
    offset = endPos
  output

proc encryptMediaFile*(plaintext: openArray[byte], mediaType: MediaType,
                       mediaKey: openArray[byte]): seq[byte] =
  ## Encrypt media into the on-server file layout: ciphertext || mac(10).
  ## fileEncSha256 in the message covers exactly these bytes.
  let enc = encryptMedia(plaintext, mediaType, mediaKey)
  result = enc.ciphertext
  result.add(enc.mac)

proc decryptMediaFile*(encFile: openArray[byte], mediaType: MediaType,
                       mediaKey: openArray[byte],
                       expectedSha256: openArray[byte] = @[]): seq[byte] =
  ## Verify fileEncSha256 (when given), split the trailing 10-byte MAC, verify
  ## HMAC(iv || ciphertext) and decrypt the ciphertext.
  if expectedSha256.len > 0 and sha256(encFile).toSeq() != @expectedSha256:
    raise newException(ValueError, "media fileEncSha256 mismatch")
  if encFile.len < MediaMacSize or ((encFile.len - MediaMacSize) mod MediaIvSize) != 0:
    raise newException(ValueError, "invalid media file length")
  let ciphertext = encFile[0 ..< encFile.len - MediaMacSize]
  let mac = encFile[encFile.len - MediaMacSize .. ^1]
  decryptMedia(ciphertext, mediaType, mediaKey, mac)

proc generateMediaKey*(): seq[byte] =
  ## 32-byte CSPRNG media key.
  randomBytes(MediaKeySize)
