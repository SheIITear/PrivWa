## Signal Protocol implementation for WhatsApp E2E encryption.
## Full X3DH + Double Ratchet: DM messages (pkmsg/msg) and group messages
## (skmsg, Sender Key Distribution). Wire envelope:
##   Message { field 2: senderKeyDistributionMessage | field 3: message
##             (ratchetKey(1), counter(2), previousCounter(3), ciphertext(4))
##             | field 4: senderKeyMessage | field 5: preKeySignalMessage }
##   ciphertext = AES-256-CBC(PKCS7) || HMAC-SHA256(macKey, senderIdentity ||
##                receiverIdentity || version+protobuf)

import std/[asyncdispatch, tables, random, base64, json, os]
{.push warning[Deprecated]: off.}
import std/threadpool
{.pop.}
import noise
import ../protocol/wa_proto
import ../store/sharded_kv

type
  BIGNUM = object
  BN_CTX = object
  EVP_CIPHER_CTX = object

const
  Curve25519FieldPrimeHex = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED"
  XEdDsaHash1Prefix = 0xFE'u8

type
  Scalar32 = array[32, byte]
  WideScalar64 = array[64, byte]
  Hash64 = array[64, byte]

proc SHA512(data: ptr uint8, count: csize_t, mdBuf: ptr uint8): ptr uint8 {.importc, header: "<openssl/sha.h>".}
proc BN_free(a: ptr BIGNUM) {.importc, header: "<openssl/bn.h>".}
proc BN_new(): ptr BIGNUM {.importc, header: "<openssl/bn.h>".}
proc BN_CTX_new(): ptr BN_CTX {.importc, header: "<openssl/bn.h>".}
proc BN_CTX_free(ctx: ptr BN_CTX) {.importc, header: "<openssl/bn.h>".}
proc BN_hex2bn(a: ptr ptr BIGNUM, str: cstring): cint {.importc, header: "<openssl/bn.h>".}
proc BN_bin2bn(s: ptr uint8, len: cint, ret: ptr BIGNUM): ptr BIGNUM {.importc, header: "<openssl/bn.h>".}
proc BN_bn2binpad(a: ptr BIGNUM, to: ptr uint8, tolen: cint): cint {.importc, header: "<openssl/bn.h>".}
proc BN_cmp(a: ptr BIGNUM, b: ptr BIGNUM): cint {.importc, header: "<openssl/bn.h>".}
proc BN_set_word(a: ptr BIGNUM, w: culong): cint {.importc, header: "<openssl/bn.h>".}
proc BN_mod_add(r, a, b, m: ptr BIGNUM, ctx: ptr BN_CTX): cint {.importc, header: "<openssl/bn.h>".}
proc BN_mod_sub(r, a, b, m: ptr BIGNUM, ctx: ptr BN_CTX): cint {.importc, header: "<openssl/bn.h>".}
proc BN_mod_mul(r, a, b, m: ptr BIGNUM, ctx: ptr BN_CTX): cint {.importc, header: "<openssl/bn.h>".}
proc BN_mod_inverse(r, a, n: ptr BIGNUM, ctx: ptr BN_CTX): ptr BIGNUM {.importc, header: "<openssl/bn.h>".}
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
proc EVP_CIPHER_CTX_set_padding(ctx: ptr EVP_CIPHER_CTX, pad: cint): cint {.importc, header: "<openssl/evp.h>".}

proc randombytes_buf(buf: ptr byte, size: csize_t) {.importc, header: "<sodium.h>".}
proc crypto_scalarmult_ed25519_base_noclamp(q: ptr byte, n: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_scalarmult_ed25519_noclamp(q: ptr byte, n: ptr byte, p: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_is_valid_point(p: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_sub(r: ptr byte, p: ptr byte, q: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_scalar_reduce(r: ptr byte, s: ptr byte) {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_scalar_negate(neg: ptr byte, s: ptr byte) {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_scalar_add(z: ptr byte, x: ptr byte, y: ptr byte) {.importc, header: "<sodium.h>".}
proc crypto_core_ed25519_scalar_mul(z: ptr byte, x: ptr byte, y: ptr byte) {.importc, header: "<sodium.h>".}
proc crypto_sign_ed25519_verify_detached(sig: ptr byte, msg: ptr byte,
  msgLen: culonglong, pk: ptr byte): cint {.importc, header: "<sodium.h>".}

proc generateSignalKeyPair*(): KeyPair {.gcsafe.}
proc curveSign*(privateKey: openArray[byte], message: openArray[byte]): seq[byte] {.gcsafe.}
proc curveVerify*(publicKey: openArray[byte], message: openArray[byte],
                  signature: openArray[byte]): bool {.gcsafe.}

proc appendBytes(dest: var seq[byte], data: openArray[byte]) {.gcsafe.} =
  for b in data:
    dest.add(b)

proc clampCurve25519Scalar(privateKey: openArray[byte]): array[32, byte] {.gcsafe.} =
  if privateKey.len < 32:
    raise newException(CatchableError, "signal private key too short")
  copyMem(addr result[0], unsafeAddr privateKey[0], 32)
  result[0] = result[0] and 248'u8
  result[31] = (result[31] and 127'u8) or 64'u8

proc reduceScalar(data: openArray[byte]): Scalar32 =
  var wide: WideScalar64
  if data.len > 0:
    copyMem(addr wide[0], unsafeAddr data[0], min(data.len, wide.len))
  crypto_core_ed25519_scalar_reduce(addr result[0], addr wide[0])

proc sha512Digest(data: openArray[byte]): Hash64 =
  let dataPtr = if data.len > 0: unsafeAddr data[0] else: nil
  discard SHA512(dataPtr, csize_t(data.len), addr result[0])

proc xeddsaHashToScalar(data: openArray[byte], prefix: byte = 0'u8): Scalar32 =
  var input: seq[byte]
  if prefix != 0'u8:
    input = newSeq[byte](32)
    for i in 0..<input.len:
      input[i] = 0xFF'u8
    input[0] = prefix
  else:
    input = @[]
  input.appendBytes(data)
  let digest = sha512Digest(input)
  crypto_core_ed25519_scalar_reduce(addr result[0], unsafeAddr digest[0])

proc randomWideScalar(): WideScalar64 =
  initSodium()
  randombytes_buf(addr result[0], csize_t(result.len))

proc toBigEndianBytes(data: openArray[byte]): seq[byte] =
  result = newSeq[byte](data.len)
  for i in 0..<data.len:
    result[i] = data[data.len - 1 - i]

proc fromBigEndianBytes(data: openArray[byte]): seq[byte] =
  result = newSeq[byte](data.len)
  for i in 0..<data.len:
    result[i] = data[data.len - 1 - i]

proc montgomeryPublicToEdwards(publicKey: openArray[byte]): array[32, byte] =
  if publicKey.len != 32:
    raise newException(CatchableError, "signal public key must be 32 bytes")

  let ctx = BN_CTX_new()
  if ctx.isNil:
    raise newException(CatchableError, "failed to allocate BN context")

  var fieldPrime: ptr BIGNUM
  var one = BN_new()
  var numerator = BN_new()
  var denominator = BN_new()
  var yCoord = BN_new()
  var inverse: ptr BIGNUM
  let publicKeyBe = toBigEndianBytes(publicKey)
  let uCoord = BN_bin2bn(unsafeAddr publicKeyBe[0], cint(publicKeyBe.len), nil)

  defer:
    if not inverse.isNil:
      BN_free(inverse)
    if not yCoord.isNil:
      BN_free(yCoord)
    if not denominator.isNil:
      BN_free(denominator)
    if not numerator.isNil:
      BN_free(numerator)
    if not one.isNil:
      BN_free(one)
    if not uCoord.isNil:
      BN_free(uCoord)
    if not fieldPrime.isNil:
      BN_free(fieldPrime)
    BN_CTX_free(ctx)

  if one.isNil or numerator.isNil or denominator.isNil or yCoord.isNil or uCoord.isNil:
    raise newException(CatchableError, "failed to allocate BN values")
  if BN_hex2bn(addr fieldPrime, Curve25519FieldPrimeHex.cstring) == 0 or fieldPrime.isNil:
    raise newException(CatchableError, "failed to load Curve25519 field prime")
  if BN_cmp(uCoord, fieldPrime) >= 0:
    raise newException(CatchableError, "signal public key is out of range")
  if BN_set_word(one, 1) != 1:
    raise newException(CatchableError, "failed to initialize BN constant")
  if BN_mod_sub(numerator, uCoord, one, fieldPrime, ctx) != 1:
    raise newException(CatchableError, "failed to compute Edwards numerator")
  if BN_mod_add(denominator, uCoord, one, fieldPrime, ctx) != 1:
    raise newException(CatchableError, "failed to compute Edwards denominator")
  inverse = BN_mod_inverse(nil, denominator, fieldPrime, ctx)
  if inverse.isNil:
    raise newException(CatchableError, "failed to invert Montgomery denominator")
  if BN_mod_mul(yCoord, numerator, inverse, fieldPrime, ctx) != 1:
    raise newException(CatchableError, "failed to compute Edwards public key")

  var yCoordBe = newSeq[byte](32)
  if BN_bn2binpad(yCoord, addr yCoordBe[0], cint(yCoordBe.len)) != cint(yCoordBe.len):
    raise newException(CatchableError, "failed to serialize Edwards public key")
  let yCoordLe = fromBigEndianBytes(yCoordBe)
  copyMem(addr result[0], unsafeAddr yCoordLe[0], result.len)
  result[31] = result[31] and 0x7F'u8

proc curve25519PrivateToEdwards(privateKey: openArray[byte]): tuple[publicKey: array[32, byte], scalar: Scalar32] =
  let clamped = clampCurve25519Scalar(privateKey)
  let reduced = reduceScalar(clamped)
  if crypto_scalarmult_ed25519_base_noclamp(addr result.publicKey[0], unsafeAddr reduced[0]) != 0:
    raise newException(CatchableError, "failed to derive Edwards public key")
  if (result.publicKey[31] and 0x80'u8) != 0'u8:
    # XEdDSA requires the Edwards public key encoding to use sign bit 0, so the
    # matching signing scalar must be negated when the derived point has sign bit 1.
    crypto_core_ed25519_scalar_negate(addr result.scalar[0], unsafeAddr reduced[0])
  else:
    result.scalar = reduced
  # Clear the encoded Edwards X sign bit so the key matches convert_mont(u).
  result.publicKey[31] = result.publicKey[31] and 0x7F'u8

type
  SignalIdentity* = object
    registrationId*: uint32
    identityKeyPair*: KeyPair
    signedPreKey*: KeyPair
    signedPreKeyId*: uint32
    signedPreKeySignature*: seq[byte]
    preKeys*: seq[PreKey]

  PreKey* = object
    id*: uint32
    keyPair*: KeyPair

  RemotePreKeyBundle* = object
    jid*: string
    deviceIdentity*: seq[byte]
    registrationId*: uint32
    identityKey*: array[32, byte]
    signedPreKeyId*: uint32
    signedPreKey*: array[32, byte]
    signedPreKeySignature*: seq[byte]
    hasPreKey*: bool
    preKeyId*: uint32
    preKey*: array[32, byte]

  StoredMessageKeys* = object
    cipherKey*: seq[byte]
    macKey*: seq[byte]
    iv*: seq[byte]

  SessionState* = object
    ## Represents an active Signal session with another device
    remoteIdentityKey*: array[32, byte]
    rootKey*: array[32, byte]
    sendingChainKey*: array[32, byte]
    receivingChainKey*: array[32, byte]
    sendingRatchetKey*: KeyPair
    receivingRatchetKey*: array[32, byte]
    previousCounter*: uint32
    sendCounter*: uint32
    receiveCounter*: uint32
    pendingPreKeyId*: uint32
    pendingSignedPreKeyId*: uint32
    pendingBaseKey*: array[32, byte]
    hasPendingPreKey*: bool
    pendingPreKeyAvailable*: bool
    ## Base key of the PreKeySignalMessage that created this (receiver) session.
    ## Used to recognise duplicate prekey messages (same base key) instead of
    ## re-running X3DH, mirroring libsignal's findMatchingSession.
    remoteBaseKey*: array[32, byte]
    hasRemoteBaseKey*: bool
    skippedMessageKeys*: Table[string, StoredMessageKeys]
    seenMessages*: Table[string, bool]
    ## Previous sessions kept for out-of-order / re-ordered messages after a
    ## new PreKeySignalMessage replaced the active session (bounded to 4).
    archivedSessions*: seq[SessionState]

  SessionStore* = ref object
    sessions*: Table[string, SessionState]

  StoredGroupMessageKeys* = object
    cipherKey*: seq[byte]
    iv*: seq[byte]

  GroupSessionState* = object
    ## Sender key id carried in SenderKeyMessage/SenderKeyDistributionMessage
    ## (field 1). Must be stable for the lifetime of the sender key: libsignal
    ## looks up the stored sender-key state by this id when decrypting.
    keyId*: uint32
    senderKey*: array[32, byte]
    chainKey*: array[32, byte]
    signingKey*: KeyPair
    counter*: uint32
    skippedMessageKeys*: Table[uint32, StoredGroupMessageKeys]
    seenIterations*: Table[uint32, bool]
    ## Tracks device JIDs that have received our SKDM for this group session.
    ## Only populated on our own sender session (key == groupJid).
    ## Cleared on explicit group session rotation (not yet implemented).
    skdmSentDevices*: Table[string, bool]

  GroupSessionStore* = ref object
    sessions*: Table[string, GroupSessionState]

  SignalProtocol* = ref object
    identity*: SignalIdentity
    sessionStore*: SessionStore
    groupSessionStore*: GroupSessionStore
    preKeysLoadedFromDisk*: bool
    sessionKv*: ShardedKv       ## sharded DM sessions (jid -> serialized session JSON)
    groupKv*: ShardedKv         ## sharded group sessions
    lastPrekeysJson: string     ## last persisted prekeys snapshot (change detection)
    sessionSaveWorkerActive: bool
    sessionSavePending: bool
    sessionSavePath: string
    ## FlowVar from the most recently spawned disk-write thread.
    ## Synced before spawning a new write so concurrent file writes cannot occur.
    sessionWriteFv: FlowVar[bool]
    sessionWriteActive: bool
    ## Signal identity store: address (JID string) -> 32-byte Curve25519 identity key.
    ## Example: identityStore["1234567890@s.whatsapp.net"] = @[0x05, ...]
    identityStore*: Table[string, seq[byte]]

proc newSignalProtocol*(): SignalProtocol =
  initSodium()

  let identityKP = generateSignalKeyPair()
  let signedPreKP = generateSignalKeyPair()
  var signedPreKeyWithType: seq[byte] = @[5'u8]
  signedPreKeyWithType.add(@(signedPreKP.publicKey))

  # Generate pre-keys
  var preKeys: seq[PreKey] = @[]
  for i in 1..20:
    preKeys.add(PreKey(
      id: uint32(i),
      keyPair: generateSignalKeyPair()
    ))

  result = SignalProtocol(
    identity: SignalIdentity(
      registrationId: uint32(rand(0x3FFF)),
      identityKeyPair: identityKP,
      signedPreKey: signedPreKP,
      signedPreKeyId: 1,
      signedPreKeySignature: curveSign(identityKP.privateKey, signedPreKeyWithType),
      preKeys: preKeys,
    ),
    sessionStore: SessionStore(sessions: initTable[string, SessionState]()),
    groupSessionStore: GroupSessionStore(sessions: initTable[string, GroupSessionState]()),
    preKeysLoadedFromDisk: false,
    sessionKv: nil,
    groupKv: nil,
    lastPrekeysJson: "",
    sessionSaveWorkerActive: false,
    sessionSavePending: false,
    sessionSavePath: "",
    sessionWriteActive: false,
    identityStore: initTable[string, seq[byte]](),
  )

proc putIdentity*(sp: SignalProtocol, address: string, identityKey: openArray[byte]) =
  ## Record a peer's Signal identity key: putIdentity(address, 32-byte key).
  sp.identityStore[address] = @identityKey

proc getIdentity*(sp: SignalProtocol, address: string): seq[byte] =
  sp.identityStore.getOrDefault(address, @[])

proc getNextPreKeyId*(sp: SignalProtocol): uint32 =
  ## Get the next available prekey ID
  var maxId: uint32 = 0
  for pk in sp.identity.preKeys:
    if pk.id > maxId:
      maxId = pk.id
  return maxId + 1

proc storePreKey*(sp: SignalProtocol, keyId: uint32, keyPair: KeyPair) =
  ## Store a generated prekey
  sp.identity.preKeys.add(PreKey(id: keyId, keyPair: keyPair))

proc parseSignalPublicKey*(data: openArray[byte]): array[32, byte] =
  if data.len == 32:
    copyMem(addr result[0], unsafeAddr data[0], 32)
    return
  if data.len == 33 and data[0] == 5'u8:
    copyMem(addr result[0], unsafeAddr data[1], 32)
    return
  raise newException(ValueError, "invalid signal public key length: " & $data.len)

const
  SignalCurrentVersion = 3
  WhisperTextInfo = "WhisperText"
  WhisperRatchetInfo = "WhisperRatchet"
  WhisperMessageKeysInfo = "WhisperMessageKeys"
  MaxStoredSkippedMessageKeys = 512
  MaxSeenReplayEntries = 1024

proc bytesSeq(data: openArray[byte]): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc bytesKey(data: openArray[byte], counter: uint32): string =
  result = encode(bytesSeq(data)) & ":" & $counter

proc trimMessageKeyCache[T](cache: var Table[T, StoredMessageKeys], maxEntries: int) =
  while cache.len > maxEntries:
    var keyToDelete: T
    var found = false
    for key in cache.keys:
      keyToDelete = key
      found = true
      break
    if not found:
      break
    cache.del(keyToDelete)

proc trimSeenCache[T](cache: var Table[T, bool], maxEntries: int) =
  while cache.len > maxEntries:
    var keyToDelete: T
    var found = false
    for key in cache.keys:
      keyToDelete = key
      found = true
      break
    if not found:
      break
    cache.del(keyToDelete)

proc trimGroupKeyCache(cache: var Table[uint32, StoredGroupMessageKeys], maxEntries: int) =
  while cache.len > maxEntries:
    var keyToDelete: uint32 = 0
    var found = false
    for key in cache.keys:
      keyToDelete = key
      found = true
      break
    if not found:
      break
    cache.del(keyToDelete)

proc stringBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc prefixedSignalPubKeyBytes(publicKey: openArray[byte]): seq[byte] =
  result = @[5'u8]
  result.add(publicKey)

proc signalVersionByte(version: int): byte =
  byte((version shl 4) or version)

proc cryptoRandUint32(): uint32 =
  ## Generate a cryptographically secure random uint32.
  let rb = randomBytes(4)
  (uint32(rb[0]) shl 24) or (uint32(rb[1]) shl 16) or (uint32(rb[2]) shl 8) or uint32(rb[3])

proc padMessage*(plaintext: openArray[byte]): seq[byte] =
  ## Message padding: append 1..15 copies of one random pad byte to the plaintext
  ## (last byte = pad length, <= 15) before Signal encryption.
  result = @plaintext
  let rndBytes = randomBytes(4)
  var padByte = uint8((uint32(rndBytes[0]) shl 24 or uint32(rndBytes[1]) shl 16 or
    uint32(rndBytes[2]) shl 8 or uint32(rndBytes[3])) mod 15 + 1)
  for i in 0 ..< int(padByte):
    result.add(padByte)

proc unpadMessage*(plaintext: openArray[byte]): seq[byte] =
  ## Strip the trailing 1..15 identical pad bytes added before encryption.
  if plaintext.len == 0:
    return @[]
  # Signal v3 messages (current) don't need unpadding; protobuf ignores extra bytes.
  # But for robustness, we trim if the last byte looks like valid padding.
  let lastByte = plaintext[^1]
  if lastByte > 0 and lastByte <= 0x0F and int(lastByte) <= plaintext.len:
    # Validate all padding bytes are identical
    var validPad = true
    for i in plaintext.len - int(lastByte) ..< plaintext.len:
      if plaintext[i] != lastByte:
        validPad = false
        break
    if validPad:
      return @(plaintext[0 ..< plaintext.len - int(lastByte)])
  return @plaintext

proc appendArray(dest: var seq[byte], data: array[32, byte]) =
  for b in data:
    dest.add(b)

proc aesCbcEncrypt(key: openArray[byte], iv: openArray[byte], plaintext: openArray[byte]): seq[byte] {.gcsafe.} =
  ## AES-256-CBC encrypt with NO automatic padding (input must already be padded to 16-byte blocks)
  if key.len != 32 or iv.len != 16:
    raise newException(CatchableError, "AES-CBC requires 32-byte key and 16-byte IV")
  if plaintext.len mod 16 != 0:
    raise newException(CatchableError, "AES-CBC plaintext must be padded to 16-byte blocks")
  let ctx = EVP_CIPHER_CTX_new()
  if ctx.isNil:
    raise newException(CatchableError, "failed to allocate AES-CBC context")
  defer: EVP_CIPHER_CTX_free(ctx)

  result = newSeq[byte](plaintext.len + 32)
  var outLen1: cint = 0
  var outLen2: cint = 0
  if EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nil, unsafeAddr key[0], unsafeAddr iv[0]) != 1:
    raise newException(CatchableError, "AES-CBC init failed")
  discard EVP_CIPHER_CTX_set_padding(ctx, 0)
  if plaintext.len > 0:
    let inPtr = unsafeAddr plaintext[0]
    if EVP_EncryptUpdate(ctx, addr result[0], addr outLen1, inPtr, plaintext.len.cint) != 1:
      raise newException(CatchableError, "AES-CBC update failed")
  if EVP_EncryptFinal_ex(ctx, addr result[outLen1], addr outLen2) != 1:
    raise newException(CatchableError, "AES-CBC final failed")
  result.setLen(outLen1 + outLen2)

proc aesCbcDecrypt(key: openArray[byte], iv: openArray[byte], ciphertext: openArray[byte]): seq[byte] {.gcsafe.} =
  ## AES-256-CBC decrypt with NO automatic padding (caller must unpad)
  if key.len != 32 or iv.len != 16:
    raise newException(CatchableError, "AES-CBC requires 32-byte key and 16-byte IV")
  let ctx = EVP_CIPHER_CTX_new()
  if ctx.isNil:
    raise newException(CatchableError, "failed to allocate AES-CBC context")
  defer: EVP_CIPHER_CTX_free(ctx)

  result = newSeq[byte](ciphertext.len + 16)
  var outLen1: cint = 0
  var outLen2: cint = 0
  if EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nil, unsafeAddr key[0], unsafeAddr iv[0]) != 1:
    raise newException(CatchableError, "AES-CBC init failed")
  discard EVP_CIPHER_CTX_set_padding(ctx, 0)
  if ciphertext.len > 0:
    let inPtr = unsafeAddr ciphertext[0]
    if EVP_DecryptUpdate(ctx, addr result[0], addr outLen1, inPtr, ciphertext.len.cint) != 1:
      raise newException(CatchableError, "AES-CBC update failed")
  if EVP_DecryptFinal_ex(ctx, addr result[outLen1], addr outLen2) != 1:
    raise newException(CatchableError, "AES-CBC final failed")
  result.setLen(outLen1 + outLen2)

proc pkcs7Pad(plaintext: openArray[byte], blockSize: int = 16): seq[byte] {.gcsafe.} =
  ## PKCS7 pad plaintext to a multiple of blockSize
  result = bytesSeq(plaintext)
  let padLen = blockSize - (plaintext.len mod blockSize)
  for _ in 0..<padLen:
    result.add(byte(padLen))

proc pkcs7Unpad(data: openArray[byte]): seq[byte] =
  ## Remove PKCS7 padding from decrypted data
  if data.len == 0:
    return @[]
  let padLen = int(data[^1])
  if padLen < 1 or padLen > 16 or padLen > data.len:
    return bytesSeq(data)  # Invalid padding, return as-is
  for i in data.len - padLen ..< data.len:
    if data[i] != byte(padLen):
      return bytesSeq(data)  # Invalid padding, return as-is
  result = bytesSeq(data[0 ..< data.len - padLen])

proc deriveMessageKeys(chainKey: openArray[byte], counter: uint32): tuple[cipherKey: seq[byte], macKey: seq[byte], iv: seq[byte], index: uint32] {.gcsafe.} =
  let inputKeyMaterial = hmacSha256(chainKey, [1'u8])
  let keyMaterial = hkdf(salt = @[], ikm = inputKeyMaterial, info = stringBytes(WhisperMessageKeysInfo), length = 80)
  result.cipherKey = keyMaterial[0 ..< 32]
  result.macKey = keyMaterial[32 ..< 64]
  result.iv = keyMaterial[64 ..< 80]
  result.index = counter

proc nextChainKey(chainKey: openArray[byte]): array[32, byte] =
  result = hmacSha256(chainKey, [2'u8])

proc computeSignalMac(macKey: openArray[byte], senderIdentityKey: openArray[byte],
                      receiverIdentityKey: openArray[byte], serialized: openArray[byte],
                      messageVersion: int): seq[byte] =
  var macInput: seq[byte] = @[]
  if messageVersion >= 3:
    macInput.add(prefixedSignalPubKeyBytes(senderIdentityKey))
    macInput.add(prefixedSignalPubKeyBytes(receiverIdentityKey))
  macInput.add(serialized)
  let fullMac = hmacSha256(macKey, macInput)
  result = newSeq[byte](8)
  copyMem(addr result[0], unsafeAddr fullMac[0], 8)

proc serializeSignalMessage(senderRatchetKey: openArray[byte], counter: uint32,
                            previousCounter: uint32, ciphertext: openArray[byte],
                            mac: openArray[byte] = [], version: int = 0): seq[byte] =
  let msg = newProtoMessage()
  msg.addBytes(1, senderRatchetKey)
  msg.addVarint(2, uint64(counter))
  msg.addVarint(3, uint64(previousCounter))
  msg.addBytes(4, ciphertext)
  if version > 0:
    result.add(signalVersionByte(version))
  result.add(msg.encode())
  result.add(mac)

proc serializePreKeySignalMessage(registrationId: uint32, preKeyId: uint32,
                                  includePreKey: bool, signedPreKeyId: uint32,
                                  baseKey: openArray[byte], identityKey: openArray[byte],
                                  message: openArray[byte], version: int): seq[byte] =
  let msg = newProtoMessage()
  if includePreKey:
    msg.addVarint(1, uint64(preKeyId))
  msg.addBytes(2, baseKey)
  msg.addBytes(3, identityKey)
  msg.addBytes(4, message)
  msg.addVarint(5, uint64(registrationId))
  msg.addVarint(6, uint64(signedPreKeyId))
  result.add(signalVersionByte(version))
  result.add(msg.encode())

proc createSenderSession(sp: SignalProtocol, bundle: RemotePreKeyBundle): SessionState =
  let signedPreKeyBytes = prefixedSignalPubKeyBytes(bundle.signedPreKey)
  if not curveVerify(bundle.identityKey, signedPreKeyBytes, bundle.signedPreKeySignature):
    raise newException(CatchableError, "signed prekey signature verification failed for " & bundle.jid)

  let baseKey = generateSignalKeyPair()
  var masterSecret: seq[byte] = @[]
  for _ in 0..<32:
    masterSecret.add(0xFF'u8)
  masterSecret.appendArray(dh(sp.identity.identityKeyPair.privateKey, bundle.signedPreKey))
  masterSecret.appendArray(dh(baseKey.privateKey, bundle.identityKey))
  masterSecret.appendArray(dh(baseKey.privateKey, bundle.signedPreKey))
  if bundle.hasPreKey:
    masterSecret.appendArray(dh(baseKey.privateKey, bundle.preKey))

  let initialSecrets = hkdf(salt = @[], ikm = masterSecret, info = stringBytes(WhisperTextInfo), length = 64)
  var initialRootKey: array[32, byte]
  var receiverChainKey: array[32, byte]
  copyMem(addr initialRootKey[0], unsafeAddr initialSecrets[0], 32)
  copyMem(addr receiverChainKey[0], unsafeAddr initialSecrets[32], 32)

  let sendingRatchetKey = generateSignalKeyPair()
  let ratchetSecret = dh(sendingRatchetKey.privateKey, bundle.signedPreKey)
  let ratchetSecrets = hkdf(salt = initialRootKey, ikm = ratchetSecret, info = stringBytes(WhisperRatchetInfo), length = 64)

  result.remoteIdentityKey = bundle.identityKey
  copyMem(addr result.rootKey[0], unsafeAddr ratchetSecrets[0], 32)
  copyMem(addr result.sendingChainKey[0], unsafeAddr ratchetSecrets[32], 32)
  result.receivingChainKey = receiverChainKey
  result.sendingRatchetKey = sendingRatchetKey
  result.receivingRatchetKey = bundle.signedPreKey
  result.previousCounter = 0
  result.sendCounter = 0
  result.receiveCounter = 0
  result.pendingPreKeyId = bundle.preKeyId
  result.pendingSignedPreKeyId = bundle.signedPreKeyId
  result.pendingBaseKey = baseKey.publicKey
  result.hasPendingPreKey = true
  result.pendingPreKeyAvailable = bundle.hasPreKey
  result.skippedMessageKeys = initTable[string, StoredMessageKeys]()
  result.seenMessages = initTable[string, bool]()

proc hasSession*(sp: SignalProtocol, jid: string): bool =
  jid in sp.sessionStore.sessions

proc createSessionFromBundle*(sp: SignalProtocol, bundle: RemotePreKeyBundle) =
  sp.sessionStore.sessions[bundle.jid] = sp.createSenderSession(bundle)

proc serializeSessionCore(session: SessionState, includeArchived: bool): JsonNode =
  var skipped = newJArray()
  for k, v in session.skippedMessageKeys:
    skipped.add(%*{"k": k, "cipherKey": encode(v.cipherKey),
                   "macKey": encode(v.macKey), "iv": encode(v.iv)})
  var seen = newJArray()
  for k in session.seenMessages.keys:
    seen.add(%k)
  result = %*{
    "remoteIdentityKey": encode(@(session.remoteIdentityKey)),
    "rootKey": encode(@(session.rootKey)),
    "sendingChainKey": encode(@(session.sendingChainKey)),
    "receivingChainKey": encode(@(session.receivingChainKey)),
    "sendingRatchetKeyPriv": encode(@(session.sendingRatchetKey.privateKey)),
    "sendingRatchetKeyPub": encode(@(session.sendingRatchetKey.publicKey)),
    "receivingRatchetKey": encode(@(session.receivingRatchetKey)),
    "sendCounter": int(session.sendCounter),
    "receiveCounter": int(session.receiveCounter),
    "previousCounter": int(session.previousCounter),
    "hasPendingPreKey": session.hasPendingPreKey,
    "pendingPreKeyId": int(session.pendingPreKeyId),
    "pendingSignedPreKeyId": int(session.pendingSignedPreKeyId),
    "pendingPreKeyAvailable": session.pendingPreKeyAvailable,
    "pendingBaseKey": encode(@(session.pendingBaseKey)),
    "hasRemoteBaseKey": session.hasRemoteBaseKey,
    "remoteBaseKey": encode(@(session.remoteBaseKey)),
    "skippedMessageKeys": skipped,
    "seenMessages": seen,
  }
  if includeArchived:
    var arch = newJArray()
    for s in session.archivedSessions:
      arch.add(serializeSessionCore(s, false))
    result["archivedSessions"] = arch

proc serializeSession*(session: SessionState): JsonNode =
  ## Serialize a session state (incl. skipped keys, replay cache, archived sessions).
  serializeSessionCore(session, true)

proc loadKeyArray(data: string): array[32, byte] =
  let decoded = base64.decode(data)
  if decoded.len < 32:
    raise newException(CatchableError, "session key data too short: " & $decoded.len & " bytes, expected 32")
  copyMem(addr result[0], unsafeAddr decoded[0], 32)

proc deserializeSession*(j: JsonNode): SessionState =
  ## Deserialize a session state from JSON (skipped keys / seen / archived optional).
  result = SessionState(
    remoteIdentityKey: loadKeyArray(j["remoteIdentityKey"].getStr),
    rootKey: loadKeyArray(j["rootKey"].getStr),
    sendingChainKey: loadKeyArray(j["sendingChainKey"].getStr),
    receivingChainKey: loadKeyArray(j["receivingChainKey"].getStr),
    sendingRatchetKey: KeyPair(
      privateKey: loadKeyArray(j["sendingRatchetKeyPriv"].getStr),
      publicKey: loadKeyArray(j["sendingRatchetKeyPub"].getStr),
    ),
    receivingRatchetKey: loadKeyArray(j["receivingRatchetKey"].getStr),
    sendCounter: uint32(j["sendCounter"].getInt),
    receiveCounter: uint32(j["receiveCounter"].getInt),
    previousCounter: uint32(j["previousCounter"].getInt),
    hasPendingPreKey: j["hasPendingPreKey"].getBool,
    pendingPreKeyId: uint32(j["pendingPreKeyId"].getInt),
    pendingSignedPreKeyId: uint32(j["pendingSignedPreKeyId"].getInt),
    pendingPreKeyAvailable: j["pendingPreKeyAvailable"].getBool,
    pendingBaseKey: loadKeyArray(j["pendingBaseKey"].getStr),
    hasRemoteBaseKey: if j.hasKey("hasRemoteBaseKey"): j["hasRemoteBaseKey"].getBool else: false,
    remoteBaseKey: if j.hasKey("remoteBaseKey"): loadKeyArray(j["remoteBaseKey"].getStr) else: default(array[32, byte]),
    skippedMessageKeys: initTable[string, StoredMessageKeys](),
    seenMessages: initTable[string, bool](),
    archivedSessions: @[],
  )
  if j.hasKey("skippedMessageKeys") and j["skippedMessageKeys"].kind == JArray:
    for item in j["skippedMessageKeys"]:
      result.skippedMessageKeys[item["k"].getStr] = StoredMessageKeys(
        cipherKey: cast[seq[byte]](base64.decode(item["cipherKey"].getStr)),
        macKey: cast[seq[byte]](base64.decode(item["macKey"].getStr)),
        iv: cast[seq[byte]](base64.decode(item["iv"].getStr)),
      )
  if j.hasKey("seenMessages") and j["seenMessages"].kind == JArray:
    for item in j["seenMessages"]:
      result.seenMessages[item.getStr] = true
  if j.hasKey("archivedSessions") and j["archivedSessions"].kind == JArray:
    for item in j["archivedSessions"]:
      try:
        result.archivedSessions.add(deserializeSession(item))
      except CatchableError: discard

proc buildSessionsJson(sp: SignalProtocol): string =
  ## Serialize all Signal DM sessions to a JSON string (fast, in-memory only).
  var sessObj = newJObject()
  for jid, session in sp.sessionStore.sessions:
    sessObj[jid] = serializeSession(session)
  return $sessObj

proc buildPrekeysJson(sp: SignalProtocol): string =
  ## Serialize all one-time prekeys to a JSON string.
  var pkArr = newJArray()
  for pk in sp.identity.preKeys:
    pkArr.add(%*{
      "id": int(pk.id),
      "privateKey": encode(@(pk.keyPair.privateKey)),
      "publicKey": encode(@(pk.keyPair.publicKey)),
    })
  return $pkArr

proc serializeGroupSession(gs: GroupSessionState): string =
  var skdmArr = newJArray()
  for dev in gs.skdmSentDevices.keys:
    skdmArr.add(%dev)
  var skipped = newJArray()
  for counter, v in gs.skippedMessageKeys:
    skipped.add(%*{"c": int(counter), "cipherKey": encode(v.cipherKey), "iv": encode(v.iv)})
  var seen = newJArray()
  for c in gs.seenIterations.keys:
    seen.add(%int(c))
  $(%*{
    "keyId": int64(gs.keyId),
    "senderKey": encode(@(gs.senderKey)),
    "chainKey": encode(@(gs.chainKey)),
    "signingKeyPriv": encode(@(gs.signingKey.privateKey)),
    "signingKeyPub": encode(@(gs.signingKey.publicKey)),
    "counter": int(gs.counter),
    "skdmSentDevices": skdmArr,
    "skippedMessageKeys": skipped,
    "seenIterations": seen,
  })

proc buildGroupSessionsJson(sp: SignalProtocol): string =
  ## Serialize all group sessions (sender key + SKDM distribution state) to JSON.
  var grpObj = newJObject()
  for key, gs in sp.groupSessionStore.sessions:
    grpObj[key] = parseJson(serializeGroupSession(gs))
  return $grpObj

proc ensureSessionKvs*(sp: SignalProtocol, path: string) =
  ## Lazily bind sharded KV stores to the active store path.
  if sp.sessionKv == nil or sp.sessionKv.dir != path / "sig_sessions":
    sp.sessionKv = newShardedKv(path / "sig_sessions")
    sp.groupKv = newShardedKv(path / "sig_groups")
    sp.lastPrekeysJson = ""
    discard sp.sessionKv.load()
    discard sp.groupKv.load()

proc collectSessionSnapshots*(sp: SignalProtocol, path: string): seq[StoreSnapshot] =
  ## Diff in-memory sessions against the sharded KV hot cache and emit ONLY
  ## dirty shards (O(changed / shards) disk writes instead of O(all sessions)).
  sp.ensureSessionKvs(path)
  for jid, sess in sp.sessionStore.sessions:
    discard sp.sessionKv.putIfChanged(jid, $serializeSession(sess))
  for key, gs in sp.groupSessionStore.sessions:
    discard sp.groupKv.putIfChanged(key, serializeGroupSession(gs))
  result = sp.sessionKv.snapshots()
  for snap in sp.groupKv.snapshots():
    result.add(snap)
  let pkJson = sp.buildPrekeysJson()
  if pkJson != sp.lastPrekeysJson:
    sp.lastPrekeysJson = pkJson
    result.add((path / "signal_prekeys.json", pkJson))

proc writeSessionSnapshotsToDisk(snaps: seq[StoreSnapshot]): bool {.gcsafe.} =
  ## Atomically write dirty shard/prekey snapshots in a background thread.
  result = true
  for s in snaps:
    try:
      let dir = s.path.parentDir()
      if dir.len > 0: createDir(dir)
      let tmp = s.path & ".tmp"
      writeFile(tmp, s.content)
      moveFile(tmp, s.path)
    except CatchableError as e:
      stderr.writeLine("warn: session shard write failed for " & s.path & ": " & e.msg)
      result = false

proc saveSessions*(sp: SignalProtocol, path: string) =
  ## Save all dirty session shards + prekeys synchronously (disconnect / explicit).
  let snaps = sp.collectSessionSnapshots(path)
  discard writeSessionSnapshotsToDisk(snaps)

const SessionSaveCoalesceDelayMs = 50
## Small debounce to batch back-to-back ratchet updates without leaving session
## state dirty for long enough to risk meaningful key reuse after a crash.

proc runQueuedSessionSave(sp: SignalProtocol) {.async.} =
  ## Coalesced session persistence worker.
  ## Diffs the hot cache on the event loop (CPU-only), then spawns a background
  ## thread to write ONLY the dirty shard files atomically.
  ## Ensures sequential writes via FlowVar sync before each spawn.
  try:
    while true:
      sp.sessionSavePending = false
      await sleepAsync(SessionSaveCoalesceDelayMs)
      try:
        let snaps = sp.collectSessionSnapshots(sp.sessionSavePath)
        if snaps.len > 0:
          if sp.sessionWriteActive:
            discard ^sp.sessionWriteFv
          sp.sessionWriteFv = spawn writeSessionSnapshotsToDisk(snaps)
          sp.sessionWriteActive = true
      except CatchableError as e:
        stderr.writeLine("Warning: failed to serialize Signal sessions: " & e.msg)
      if not sp.sessionSavePending:
        break
  finally:
    if sp.sessionWriteActive:
      try: discard ^sp.sessionWriteFv
      except: discard
    sp.sessionSaveWorkerActive = false

proc requestSessionSave*(sp: SignalProtocol, path: string) =
  ## Schedule a coalesced async save so encrypt/decrypt paths don't block on disk I/O.
  if sp.sessionSaveWorkerActive and sp.sessionSavePath != path:
    raise newException(ValueError,
      "cannot change signal session save path while async save is active: current=" &
      sp.sessionSavePath & " requested=" & path)
  sp.sessionSavePath = path
  if sp.sessionSaveWorkerActive:
    sp.sessionSavePending = true
    return
  sp.sessionSaveWorkerActive = true
  asyncCheck sp.runQueuedSessionSave()

proc deserializeGroupSession(gsJson: JsonNode): GroupSessionState =
  var skdmSent = initTable[string, bool]()
  if gsJson.hasKey("skdmSentDevices") and gsJson["skdmSentDevices"].kind == JArray:
    for dev in gsJson["skdmSentDevices"]:
      skdmSent[dev.getStr] = true
  result = GroupSessionState(
    keyId: if gsJson.hasKey("keyId"): uint32(gsJson["keyId"].getInt) else: 0'u32,
    senderKey: loadKeyArray(gsJson["senderKey"].getStr),
    chainKey: loadKeyArray(gsJson["chainKey"].getStr),
    signingKey: KeyPair(
      privateKey: loadKeyArray(gsJson["signingKeyPriv"].getStr),
      publicKey: loadKeyArray(gsJson["signingKeyPub"].getStr),
    ),
    counter: uint32(gsJson["counter"].getInt),
    skippedMessageKeys: initTable[uint32, StoredGroupMessageKeys](),
    seenIterations: initTable[uint32, bool](),
    skdmSentDevices: skdmSent,
  )
  if gsJson.hasKey("skippedMessageKeys") and gsJson["skippedMessageKeys"].kind == JArray:
    for item in gsJson["skippedMessageKeys"]:
      result.skippedMessageKeys[uint32(item["c"].getInt)] = StoredGroupMessageKeys(
        cipherKey: cast[seq[byte]](base64.decode(item["cipherKey"].getStr)),
        iv: cast[seq[byte]](base64.decode(item["iv"].getStr)),
      )
  if gsJson.hasKey("seenIterations") and gsJson["seenIterations"].kind == JArray:
    for item in gsJson["seenIterations"]:
      result.seenIterations[uint32(item.getInt)] = true

proc loadSessions*(sp: SignalProtocol, path: string): bool =
  ## Load sharded sessions, prekeys, and group sessions (with legacy migration).
  sp.ensureSessionKvs(path)
  var loaded = sp.sessionKv.len > 0 or sp.groupKv.len > 0

  # One-time migration from legacy single-file signal_sessions.json / signal_group_sessions.json
  let legacySess = path / "signal_sessions.json"
  if fileExists(legacySess):
    try:
      let obj = parseJson(readFile(legacySess))
      for jid, sessionJson in obj:
        sp.sessionKv.put(jid, $sessionJson)
      discard sp.sessionKv.flushSync()
      removeFile(legacySess)
      loaded = true
    except CatchableError as e:
      stderr.writeLine("Warning: failed to migrate Signal sessions: " & e.msg)
  let legacyGrp = path / "signal_group_sessions.json"
  if fileExists(legacyGrp):
    try:
      let obj = parseJson(readFile(legacyGrp))
      for key, gsJson in obj:
        sp.groupKv.put(key, $gsJson)
      discard sp.groupKv.flushSync()
      removeFile(legacyGrp)
      loaded = true
    except CatchableError as e:
      stderr.writeLine("Warning: failed to migrate Signal group sessions: " & e.msg)

  for jid, v in sp.sessionKv.values:
    try: sp.sessionStore.sessions[jid] = deserializeSession(parseJson(v))
    except CatchableError: discard
  for key, v in sp.groupKv.values:
    try: sp.groupSessionStore.sessions[key] = deserializeGroupSession(parseJson(v))
    except CatchableError: discard

  # Prekeys — replace default-generated ones with persisted set.
  let pkPath = path / "signal_prekeys.json"
  if fileExists(pkPath):
    try:
      let arr = parseJson(readFile(pkPath))
      sp.identity.preKeys = @[]
      for item in arr:
        sp.identity.preKeys.add(PreKey(
          id: uint32(item["id"].getInt),
          keyPair: KeyPair(
            privateKey: loadKeyArray(item["privateKey"].getStr),
            publicKey: loadKeyArray(item["publicKey"].getStr),
          ),
        ))
      sp.lastPrekeysJson = $arr
      sp.preKeysLoadedFromDisk = true
    except CatchableError as e:
      stderr.writeLine("Warning: failed to load Signal prekeys: " & e.msg)
      sp.preKeysLoadedFromDisk = false

  return loaded

proc encryptMessage*(sp: SignalProtocol, jid: string,
                      plaintext: openArray[byte]): tuple[ciphertext: seq[byte], msgType: string] =
  ## Encrypt a message for a 1-on-1 chat.
  ## Applies WhatsApp message padding before Signal Protocol encryption.
  if jid notin sp.sessionStore.sessions:
    raise newException(CatchableError, "no signal session for " & jid)

  let session = sp.sessionStore.sessions[jid]
  let messageKeys = deriveMessageKeys(session.sendingChainKey, session.sendCounter)
  let paddedPlaintext = padMessage(plaintext)
  let ciphertextBody = aesCbcEncrypt(messageKeys.cipherKey, messageKeys.iv, pkcs7Pad(paddedPlaintext))
  let senderRatchetKey = prefixedSignalPubKeyBytes(session.sendingRatchetKey.publicKey)
  let withoutMac = serializeSignalMessage(senderRatchetKey, session.sendCounter, session.previousCounter,
    ciphertextBody, version = SignalCurrentVersion)
  let mac = computeSignalMac(messageKeys.macKey, sp.identity.identityKeyPair.publicKey, session.remoteIdentityKey,
    withoutMac, SignalCurrentVersion)
  let whisperMessage = serializeSignalMessage(senderRatchetKey, session.sendCounter, session.previousCounter,
    ciphertextBody, mac, SignalCurrentVersion)

  var msgType = "msg"
  var payload = whisperMessage
  if session.hasPendingPreKey:
    payload = serializePreKeySignalMessage(
      sp.identity.registrationId,
      session.pendingPreKeyId,
      session.pendingPreKeyAvailable,
      session.pendingSignedPreKeyId,
      prefixedSignalPubKeyBytes(session.pendingBaseKey),
      prefixedSignalPubKeyBytes(sp.identity.identityKeyPair.publicKey),
      whisperMessage,
      SignalCurrentVersion,
    )
    msgType = "pkmsg"
    sp.sessionStore.sessions[jid].hasPendingPreKey = false
  sp.sessionStore.sessions[jid].sendingChainKey = nextChainKey(session.sendingChainKey)
  sp.sessionStore.sessions[jid].sendCounter += 1
  return (payload, msgType)

proc createReceiverSessionFromPreKey*(sp: SignalProtocol, jid: string,
    senderIdentityKey: array[32, byte], senderBaseKey: array[32, byte],
    senderRatchetKey: array[32, byte],
    signedPreKeyId: uint32, preKeyId: uint32, hasPreKey: bool) =
  ## Create a receiver session using X3DH from an incoming PreKeySignalMessage.
  ## This is the mirror of createSenderSession but from the receiver's perspective.
  var masterSecret: seq[byte] = @[]
  for _ in 0..<32:
    masterSecret.add(0xFF'u8)

  # DH1: our signed pre-key private + sender's identity key
  masterSecret.appendArray(dh(sp.identity.signedPreKey.privateKey, senderIdentityKey))
  # DH2: our identity key private + sender's base key
  masterSecret.appendArray(dh(sp.identity.identityKeyPair.privateKey, senderBaseKey))
  # DH3: our signed pre-key private + sender's base key
  masterSecret.appendArray(dh(sp.identity.signedPreKey.privateKey, senderBaseKey))
  # DH4: our one-time pre-key private + sender's base key (if present)
  if hasPreKey:
    var foundPreKey = false
    for pk in sp.identity.preKeys:
      if pk.id == preKeyId:
        masterSecret.appendArray(dh(pk.keyPair.privateKey, senderBaseKey))
        foundPreKey = true
        break
    if not foundPreKey and preKeyId > 0:
      # Pre-key not found (may have been consumed previously); session may still
      # succeed if the sender did not include the one-time pre-key DH component.
      discard

  # Initial key derivation - same as sender's createSenderSession
  let initialSecrets = hkdf(salt = @[], ikm = masterSecret, info = stringBytes(WhisperTextInfo), length = 64)
  var initialRootKey: array[32, byte]
  var initialChainKey: array[32, byte]  # Sender's "receiverChainKey" = our "sendingChainKey" base
  copyMem(addr initialRootKey[0], unsafeAddr initialSecrets[0], 32)
  copyMem(addr initialChainKey[0], unsafeAddr initialSecrets[32], 32)

  # Ratchet step 1: derive receiving chain key using sender's ratchet key
  # This mirrors the sender's ratchet step that derived their sendingChainKey
  let ratchetDH = dh(sp.identity.signedPreKey.privateKey, senderRatchetKey)
  let ratchetSecrets = hkdf(salt = initialRootKey, ikm = ratchetDH, info = stringBytes(WhisperRatchetInfo), length = 64)
  var rootKey1: array[32, byte]
  var receivingChainKey: array[32, byte]
  copyMem(addr rootKey1[0], unsafeAddr ratchetSecrets[0], 32)
  copyMem(addr receivingChainKey[0], unsafeAddr ratchetSecrets[32], 32)

  # Ratchet step 2: generate our sending ratchet key and derive sending chain
  let sendingRatchetKey = generateSignalKeyPair()
  let sendRatchetDH = dh(sendingRatchetKey.privateKey, senderRatchetKey)
  let sendRatchetSecrets = hkdf(salt = rootKey1, ikm = sendRatchetDH, info = stringBytes(WhisperRatchetInfo), length = 64)
  var rootKey2: array[32, byte]
  var sendingChainKey: array[32, byte]
  copyMem(addr rootKey2[0], unsafeAddr sendRatchetSecrets[0], 32)
  copyMem(addr sendingChainKey[0], unsafeAddr sendRatchetSecrets[32], 32)

  # Keep the previous session (and its archived chain) so late messages that
  # were encrypted under the old session still decrypt. Bounded to 4 entries.
  var archived: seq[SessionState] = @[]
  if jid in sp.sessionStore.sessions:
    let prev = sp.sessionStore.sessions[jid]
    for old in prev.archivedSessions:
      if archived.len < 3: archived.add(old)
    if archived.len < 4: archived.add(prev)
  sp.putIdentity(jid, @(senderIdentityKey))
  sp.sessionStore.sessions[jid] = SessionState(
    remoteIdentityKey: senderIdentityKey,
    rootKey: rootKey2,
    sendingChainKey: sendingChainKey,
    receivingChainKey: receivingChainKey,
    sendingRatchetKey: sendingRatchetKey,
    receivingRatchetKey: senderRatchetKey,
    previousCounter: 0,
    sendCounter: 0,
    receiveCounter: 0,
    hasPendingPreKey: false,
    remoteBaseKey: senderBaseKey,
    hasRemoteBaseKey: true,
    skippedMessageKeys: initTable[string, StoredMessageKeys](),
    seenMessages: initTable[string, bool](),
    archivedSessions: archived,
  )

proc storeSkippedDmMessageKey(session: var SessionState, ratchetKey: openArray[byte],
                              counter: uint32, messageKeys: StoredMessageKeys) =
  let key = bytesKey(ratchetKey, counter)
  session.skippedMessageKeys[key] = messageKeys
  trimMessageKeyCache(session.skippedMessageKeys, MaxStoredSkippedMessageKeys)

proc markSeenDmMessage(session: var SessionState, ratchetKey: openArray[byte], counter: uint32) =
  session.seenMessages[bytesKey(ratchetKey, counter)] = true
  trimSeenCache(session.seenMessages, MaxSeenReplayEntries)

proc storeSkippedGroupMessageKey(session: var GroupSessionState, counter: uint32,
                                 messageKeys: StoredGroupMessageKeys) =
  session.skippedMessageKeys[counter] = messageKeys
  trimGroupKeyCache(session.skippedMessageKeys, MaxStoredSkippedMessageKeys)

proc markSeenGroupMessage(session: var GroupSessionState, counter: uint32) =
  session.seenIterations[counter] = true
  trimSeenCache(session.seenIterations, MaxSeenReplayEntries)

proc decryptWithSession(sp: SignalProtocol, jid: string,
    session: var SessionState, message: openArray[byte]): seq[byte] =
  ## Decrypt one WhisperMessage against a specific session state (mutates it).
  if message.len < 10:
    raise newException(CatchableError, "Signal message too short: " & $message.len & " bytes")

  let version = int(message[0] shr 4)
  let macBytes = message[message.len - 8 ..< message.len]
  let body = message[1 ..< message.len - 8]
  let msgProto = wa_proto.decode(body)

  let ratchetKeyBytes = msgProto.getBytes(1)
  let counter = uint32(msgProto.getVarint(2))
  let previousCounter = uint32(msgProto.getVarint(3))
  let ciphertextBody = msgProto.getBytes(4)

  if ratchetKeyBytes.len == 0 or ciphertextBody.len == 0:
    raise newException(CatchableError, "Signal message missing ratchet key or ciphertext")

  let ratchetKey = parseSignalPublicKey(ratchetKeyBytes)
  let ratchetMessageKey = bytesKey(ratchetKey, counter)

  if ratchetMessageKey in session.seenMessages:
    raise newException(CatchableError, "duplicate Signal message")

  if ratchetMessageKey in session.skippedMessageKeys:
    let cachedKeys = session.skippedMessageKeys[ratchetMessageKey]
    session.skippedMessageKeys.del(ratchetMessageKey)

    let serializedForMac = bytesSeq(message[0 ..< message.len - 8])
    let expectedMac = computeSignalMac(cachedKeys.macKey,
      session.remoteIdentityKey, sp.identity.identityKeyPair.publicKey,
      serializedForMac, version)
    var macMatch = true
    for i in 0..<min(8, expectedMac.len):
      if i < macBytes.len and macBytes[i] != expectedMac[i]:
        macMatch = false
        break
    if not macMatch:
      raise newException(CatchableError, "Signal MAC verification failed")

    let decrypted = aesCbcDecrypt(cachedKeys.cipherKey, cachedKeys.iv, ciphertextBody)
    session.markSeenDmMessage(ratchetKey, counter)
    return unpadMessage(pkcs7Unpad(decrypted))

  # Check if ratchet key changed - perform DH ratchet step if needed
  if ratchetKey != session.receivingRatchetKey:
    let dhResult = dh(session.sendingRatchetKey.privateKey, ratchetKey)
    let ratchetSecrets = hkdf(salt = session.rootKey, ikm = dhResult,
      info = stringBytes(WhisperRatchetInfo), length = 64)
    copyMem(addr session.rootKey[0], unsafeAddr ratchetSecrets[0], 32)
    copyMem(addr session.receivingChainKey[0], unsafeAddr ratchetSecrets[32], 32)
    session.receivingRatchetKey = ratchetKey
    session.previousCounter = session.sendCounter
    session.receiveCounter = 0

    let newSendingRatchetKey = generateSignalKeyPair()
    let sendDhResult = dh(newSendingRatchetKey.privateKey, ratchetKey)
    let sendRatchetSecrets = hkdf(salt = session.rootKey, ikm = sendDhResult,
      info = stringBytes(WhisperRatchetInfo), length = 64)
    copyMem(addr session.rootKey[0], unsafeAddr sendRatchetSecrets[0], 32)
    copyMem(addr session.sendingChainKey[0], unsafeAddr sendRatchetSecrets[32], 32)
    session.sendingRatchetKey = newSendingRatchetKey
    session.sendCounter = 0

  # Advance receiving chain key to the correct counter (skip forward if needed)
  var currentChainKey = session.receivingChainKey
  var currentCounter = session.receiveCounter
  if counter < currentCounter:
    raise newException(CatchableError, "received stale Signal message (counter too old)")
  while currentCounter < counter:
    let skippedKeys = deriveMessageKeys(currentChainKey, currentCounter)
    session.storeSkippedDmMessageKey(ratchetKey, currentCounter, StoredMessageKeys(
      cipherKey: skippedKeys.cipherKey,
      macKey: skippedKeys.macKey,
      iv: skippedKeys.iv,
    ))
    currentChainKey = nextChainKey(currentChainKey)
    currentCounter += 1

  let messageKeys = deriveMessageKeys(currentChainKey, counter)

  let serializedForMac = bytesSeq(message[0 ..< message.len - 8])
  let expectedMac = computeSignalMac(messageKeys.macKey,
    session.remoteIdentityKey, sp.identity.identityKeyPair.publicKey,
    serializedForMac, version)
  var macMatch = true
  for i in 0..<min(8, expectedMac.len):
    if i < macBytes.len and macBytes[i] != expectedMac[i]:
      macMatch = false
      break
  if not macMatch:
    raise newException(CatchableError, "Signal MAC verification failed")

  let decrypted = aesCbcDecrypt(messageKeys.cipherKey, messageKeys.iv, ciphertextBody)

  session.receivingChainKey = nextChainKey(currentChainKey)
  session.receiveCounter = counter + 1
  session.markSeenDmMessage(ratchetKey, counter)

  return unpadMessage(pkcs7Unpad(decrypted))

proc decryptInnerSignalMessage(sp: SignalProtocol, jid: string,
    message: openArray[byte]): seq[byte] =
  ## Decrypt a WhisperMessage against the active session; if that fails and
  ## archived sessions exist (session replaced by a newer pkmsg), try those.
  if jid notin sp.sessionStore.sessions:
    raise newException(CatchableError, "no session for " & jid)

  var session = sp.sessionStore.sessions[jid]
  try:
    result = sp.decryptWithSession(jid, session, message)
    sp.sessionStore.sessions[jid] = session
    return
  except CatchableError as activeErr:
    if session.archivedSessions.len == 0:
      raise activeErr
    for i in 0 ..< session.archivedSessions.len:
      var arch = session.archivedSessions[i]
      try:
        result = sp.decryptWithSession(jid, arch, message)
        session.archivedSessions[i] = arch
        sp.sessionStore.sessions[jid] = session
        return
      except CatchableError:
        discard
    raise activeErr

proc decryptMessage*(sp: SignalProtocol, jid: string,
                      ciphertext: openArray[byte], msgType: string): seq[byte] =
  ## Decrypt a Signal protocol message (msg or pkmsg type)
  if msgType == "pkmsg":
    # PreKeySignalMessage: [version_byte][protobuf_body]
    if ciphertext.len < 2:
      raise newException(CatchableError, "pkmsg too short")

    let body = ciphertext[1..^1]
    let pkmsg = wa_proto.decode(body)

    # Extract PreKeySignalMessage fields
    let hasPreKey = pkmsg.hasField(1)
    let preKeyId = uint32(pkmsg.getVarint(1))
    let baseKeyBytes = pkmsg.getBytes(2)
    let identityKeyBytes = pkmsg.getBytes(3)
    let innerMessage = pkmsg.getBytes(4)
    let signedPreKeyId = uint32(pkmsg.getVarint(6))

    if baseKeyBytes.len == 0 or identityKeyBytes.len == 0 or innerMessage.len == 0:
      raise newException(CatchableError, "pkmsg missing required fields")

    let baseKey = parseSignalPublicKey(baseKeyBytes)
    let identityKey = parseSignalPublicKey(identityKeyBytes)

    # Parse the inner Signal message to get the sender's ratchet key
    if innerMessage.len < 10:
      raise newException(CatchableError, "inner Signal message too short")
    let innerBody = innerMessage[1 ..< innerMessage.len - 8]
    let innerProto = wa_proto.decode(innerBody)
    let senderRatchetKeyBytes = innerProto.getBytes(1)
    if senderRatchetKeyBytes.len == 0:
      raise newException(CatchableError, "inner message missing ratchet key")
    let senderRatchetKey = parseSignalPublicKey(senderRatchetKeyBytes)

    # Duplicate prekey message (same base key as an existing / archived session
    # for this address): reuse that session instead of re-running X3DH — its
    # one-time prekey may already have been consumed (libsignal does the same).
    var reuseExisting = false
    if jid in sp.sessionStore.sessions:
      let existing = sp.sessionStore.sessions[jid]
      if existing.hasRemoteBaseKey and existing.remoteBaseKey == baseKey:
        reuseExisting = true
      else:
        for arch in existing.archivedSessions:
          if arch.hasRemoteBaseKey and arch.remoteBaseKey == baseKey:
            reuseExisting = true
            break
    if not reuseExisting:
      # Create receiver session using X3DH
      sp.createReceiverSessionFromPreKey(jid, identityKey, baseKey,
        senderRatchetKey, signedPreKeyId, preKeyId, hasPreKey)

    # Decrypt the inner Signal message
    let plaintext = sp.decryptInnerSignalMessage(jid, innerMessage)
    # One-time prekey consumed: drop it locally so a later pkmsg cannot reuse it.
    if hasPreKey:
      var kept: seq[PreKey] = @[]
      for pk in sp.identity.preKeys:
        if pk.id != preKeyId: kept.add(pk)
      if kept.len != sp.identity.preKeys.len:
        sp.identity.preKeys = kept
        sp.lastPrekeysJson = ""
    return plaintext

  elif msgType == "msg":
    return sp.decryptInnerSignalMessage(jid, ciphertext)

  else:
    raise newException(CatchableError, "unsupported Signal message type: " & msgType)

proc createGroupSession*(sp: SignalProtocol, groupJid: string) =
  ## Create a sender key distribution for group messaging (Sender Key Protocol).
  ## Generates a signing key pair and a random chain key for the group.
  let signingKP = generateSignalKeyPair()
  let chainKeyBytes = randomBytes(32)
  var chainKey: array[32, byte]
  copyMem(addr chainKey[0], unsafeAddr chainKeyBytes[0], 32)

  sp.groupSessionStore.sessions[groupJid] = GroupSessionState(
    keyId: cryptoRandUint32(),
    senderKey: signingKP.publicKey,
    chainKey: chainKey,
    signingKey: signingKP,
    counter: 0,
    skippedMessageKeys: initTable[uint32, StoredGroupMessageKeys](),
    seenIterations: initTable[uint32, bool](),
    skdmSentDevices: initTable[string, bool](),
  )

proc rotateGroupSession*(sp: SignalProtocol, groupJid: string) =
  ## Generate a fresh sender key + chain key and force SKDM redistribution
  ## to every device (used when peers report decryption failure on our group msgs).
  sp.createGroupSession(groupJid)

proc hasSentSkdmToDevice*(sp: SignalProtocol, groupJid, deviceJid: string): bool =
  ## Return true if we have already distributed our current SKDM to this device.
  if groupJid notin sp.groupSessionStore.sessions:
    return false
  return deviceJid in sp.groupSessionStore.sessions[groupJid].skdmSentDevices

proc markSkdmSentToDevice*(sp: SignalProtocol, groupJid, deviceJid: string) =
  ## Record that we have successfully distributed our SKDM to this device.
  if groupJid notin sp.groupSessionStore.sessions:
    sp.createGroupSession(groupJid)
  sp.groupSessionStore.sessions[groupJid].skdmSentDevices[deviceJid] = true

proc buildSenderKeyDistributionMessage*(sp: SignalProtocol, groupJid: string): seq[byte] =
  ## Build a Sender Key Distribution Message (SKDM) for a group.
  ## This must be sent to all group members before sending encrypted group messages.
  ## Format: version_byte + protobuf(id, iteration, chainKey, signingKey)
  if groupJid notin sp.groupSessionStore.sessions:
    sp.createGroupSession(groupJid)

  let session = sp.groupSessionStore.sessions[groupJid]
  let msg = newProtoMessage()
  msg.addVarint(1, uint64(session.keyId))       # sender key id (stable per session)
  msg.addVarint(2, uint64(session.counter))     # iteration / chain index
  msg.addBytes(3, @(session.chainKey))          # chain key
  msg.addBytes(4, prefixedSignalPubKeyBytes(session.signingKey.publicKey))  # signing key (33 bytes)

  result = @[signalVersionByte(SignalCurrentVersion)]
  result.add(msg.encode())

proc processSenderKeyDistributionMessage*(sp: SignalProtocol, groupJid: string,
    senderJid: string, skdmBytes: openArray[byte]) =
  ## Process an incoming SKDM to establish a receiving group session.
  if skdmBytes.len < 2:
    raise newException(CatchableError, "SKDM too short")

  let body = skdmBytes[1..^1]  # Skip version byte
  let msg = wa_proto.decode(body)
  let keyId = uint32(msg.getVarint(1))
  let iteration = uint32(msg.getVarint(2))
  let chainKeyBytes = msg.getBytes(3)
  let signingKeyBytes = msg.getBytes(4)

  if chainKeyBytes.len < 32 or signingKeyBytes.len == 0:
    raise newException(CatchableError, "SKDM missing required fields")

  var chainKey: array[32, byte]
  copyMem(addr chainKey[0], unsafeAddr chainKeyBytes[0], 32)

  let signingKey = parseSignalPublicKey(signingKeyBytes)
  let sessionKey = groupJid & ":" & senderJid
  sp.groupSessionStore.sessions[sessionKey] = GroupSessionState(
    keyId: keyId,
    senderKey: signingKey,
    chainKey: chainKey,
    signingKey: KeyPair(publicKey: signingKey),  # Only public key needed for receiving
    counter: iteration,
    skippedMessageKeys: initTable[uint32, StoredGroupMessageKeys](),
    seenIterations: initTable[uint32, bool](),
    skdmSentDevices: initTable[string, bool](),  # Not used for receive sessions
  )

proc deriveGroupMessageKey(chainKey: array[32, byte]): tuple[cipherKey: seq[byte], iv: seq[byte], nextChainKey: array[32, byte]] {.gcsafe.} =
  ## Derive message keys for group (Sender Key) encryption.
  ## Uses HMAC chain advancement similar to Signal's individual message keys.
  let messageKeyInput = hmacSha256(chainKey, [1'u8])
  let keyMaterial = hkdf(salt = @[], ikm = messageKeyInput,
    info = stringBytes("WhisperGroup"), length = 48)
  # Signal SenderKeyMessage key layout (libsignal SenderMessageKey /
  # GroupCipher): the 48-byte HKDF output is a 16-byte IV followed by a
  # 32-byte cipher key. The previous order (cipherKey first, IV last) broke
  # interoperability with libsignal/HyperMeow group messages.
  result.iv = keyMaterial[0 ..< 16]
  result.cipherKey = keyMaterial[16 ..< 48]
  result.nextChainKey = hmacSha256(chainKey, [2'u8])

proc encryptGroupMessage*(sp: SignalProtocol, groupJid: string,
                           plaintext: openArray[byte]): seq[byte] =
  ## Encrypt a message for a group chat using Sender Key Protocol.
  ## Returns a SenderKeyMessage: version_byte + protobuf(id, iteration, ciphertext) + signature
  if groupJid notin sp.groupSessionStore.sessions:
    sp.createGroupSession(groupJid)

  var session = sp.groupSessionStore.sessions[groupJid]
  let msgKeys = deriveGroupMessageKey(session.chainKey)
  let paddedPlaintext = padMessage(plaintext)
  let ciphertextBody = aesCbcEncrypt(msgKeys.cipherKey, msgKeys.iv, pkcs7Pad(paddedPlaintext))

  let innerMsg = newProtoMessage()
  innerMsg.addVarint(1, uint64(session.keyId))       # sender key id (stable per session)
  innerMsg.addVarint(2, uint64(session.counter))     # iteration
  innerMsg.addBytes(3, ciphertextBody)               # ciphertext

  var serialized: seq[byte] = @[signalVersionByte(SignalCurrentVersion)]
  serialized.add(innerMsg.encode())

  # Sign the message with our sender key
  let signature = curveSign(session.signingKey.privateKey, serialized)
  serialized.add(signature)

  # Advance chain key
  session.chainKey = msgKeys.nextChainKey
  session.counter += 1
  sp.groupSessionStore.sessions[groupJid] = session

  return serialized

proc decryptGroupMessage*(sp: SignalProtocol, groupJid: string,
                           senderJid: string, ciphertext: openArray[byte]): seq[byte] =
  ## Decrypt a group message using Sender Key Protocol.
  let sessionKey = groupJid & ":" & senderJid
  if sessionKey notin sp.groupSessionStore.sessions:
    raise newException(CatchableError, "no group session for " & sessionKey)

  if ciphertext.len < 66:  # version(1) + min_proto + signature(64)
    raise newException(CatchableError, "SenderKeyMessage too short")

  var session = sp.groupSessionStore.sessions[sessionKey]

  # Split: version_byte + protobuf | 64-byte signature
  let signedPart = ciphertext[0 ..< ciphertext.len - 64]
  let signature = ciphertext[ciphertext.len - 64 ..< ciphertext.len]

  # Verify signature
  if not curveVerify(session.senderKey, signedPart, signature):
    raise newException(CatchableError, "SenderKeyMessage signature verification failed")

  let body = ciphertext[1 ..< ciphertext.len - 64]
  let msg = wa_proto.decode(body)
  let iteration = uint32(msg.getVarint(2))
  let ciphertextBody = msg.getBytes(3)

  if ciphertextBody.len == 0:
    raise newException(CatchableError, "SenderKeyMessage missing ciphertext")

  if iteration in session.seenIterations:
    raise newException(CatchableError, "duplicate SenderKeyMessage")

  if iteration in session.skippedMessageKeys:
    let cachedKeys = session.skippedMessageKeys[iteration]
    session.skippedMessageKeys.del(iteration)
    let decrypted = aesCbcDecrypt(cachedKeys.cipherKey, cachedKeys.iv, ciphertextBody)
    session.markSeenGroupMessage(iteration)
    sp.groupSessionStore.sessions[sessionKey] = session
    return unpadMessage(pkcs7Unpad(decrypted))

  # Advance chain key to the correct iteration
  var currentChainKey = session.chainKey
  var currentCounter = session.counter
  if iteration < currentCounter:
    raise newException(CatchableError, "received stale SenderKeyMessage (iteration too old)")
  while currentCounter < iteration:
    let skippedKeys = deriveGroupMessageKey(currentChainKey)
    session.storeSkippedGroupMessageKey(currentCounter, StoredGroupMessageKeys(
      cipherKey: skippedKeys.cipherKey,
      iv: skippedKeys.iv,
    ))
    currentChainKey = skippedKeys.nextChainKey
    currentCounter += 1

  let msgKeys = deriveGroupMessageKey(currentChainKey)
  let decrypted = aesCbcDecrypt(msgKeys.cipherKey, msgKeys.iv, ciphertextBody)

  # Advance session past this iteration
  session.chainKey = msgKeys.nextChainKey
  session.counter = iteration + 1
  session.markSeenGroupMessage(iteration)
  sp.groupSessionStore.sessions[sessionKey] = session

  return unpadMessage(pkcs7Unpad(decrypted))

proc getRegistrationId*(sp: SignalProtocol): uint32 =
  sp.identity.registrationId

proc getIdentityPublicKey*(sp: SignalProtocol): array[32, byte] =
  sp.identity.identityKeyPair.publicKey

proc getSignedPreKeyPublic*(sp: SignalProtocol): array[32, byte] =
  sp.identity.signedPreKey.publicKey

proc curveSign*(privateKey: openArray[byte], message: openArray[byte]): seq[byte] {.gcsafe.} =
  if privateKey.len == 0:
    raise newException(CatchableError, "private key is empty")
  initSodium()
  let converted = curve25519PrivateToEdwards(privateKey)
  let randomizer = randomWideScalar()

  var nonceInput: seq[byte] = @[]
  nonceInput.appendBytes(converted.scalar)
  nonceInput.appendBytes(message)
  nonceInput.appendBytes(randomizer)
  let nonceScalar = xeddsaHashToScalar(nonceInput, XEdDsaHash1Prefix)

  var noncePoint: array[32, byte]
  if crypto_scalarmult_ed25519_base_noclamp(addr noncePoint[0], unsafeAddr nonceScalar[0]) != 0:
    raise newException(CatchableError, "curve signature nonce generation failed")

  var challengeInput: seq[byte] = @[]
  challengeInput.appendBytes(noncePoint)
  challengeInput.appendBytes(converted.publicKey)
  challengeInput.appendBytes(message)
  let challengeScalar = xeddsaHashToScalar(challengeInput)

  var challengeTimesPrivate: Scalar32
  var signatureScalar: Scalar32
  crypto_core_ed25519_scalar_mul(addr challengeTimesPrivate[0], unsafeAddr challengeScalar[0], unsafeAddr converted.scalar[0])
  crypto_core_ed25519_scalar_add(addr signatureScalar[0], unsafeAddr nonceScalar[0], unsafeAddr challengeTimesPrivate[0])

  result = newSeq[byte](64)
  copyMem(addr result[0], addr noncePoint[0], 32)
  copyMem(addr result[32], addr signatureScalar[0], 32)

proc curveVerify*(publicKey: openArray[byte], message: openArray[byte],
                  signature: openArray[byte]): bool {.gcsafe.} =
  ## XEdDSA signature verification: convert the Curve25519 public key to Ed25519,
  ## apply the sign bit from signature byte 63, then run standard Ed25519 verify.
  if publicKey.len == 0 or signature.len != 64:
    return false

  initSodium()
  var rawPublicKey: array[32, byte]
  if publicKey.len == 32:
    copyMem(addr rawPublicKey[0], unsafeAddr publicKey[0], 32)
  elif publicKey.len == 33 and publicKey[0] == 5'u8:
    copyMem(addr rawPublicKey[0], unsafeAddr publicKey[1], 32)
  else:
    return false

  # Clear the high bit of the Montgomery x-coordinate (matching Go: publicKey[31] &= 0x7F)
  rawPublicKey[31] = rawPublicKey[31] and 0x7F

  # Convert Montgomery x to Edwards y: ed_y = (mont_x - 1) / (mont_x + 1)
  var edwardsKey: array[32, byte]
  try:
    edwardsKey = montgomeryPublicToEdwards(rawPublicKey)
  except CatchableError:
    return false

  # Apply the sign bit from the signature's last byte to the Edwards key
  # This is the critical XEdDSA step that recovers the correct Edwards point
  edwardsKey[31] = edwardsKey[31] or (signature[63] and 0x80'u8)

  # Clear the sign bit from the signature for standard Ed25519 verification
  var sigCopy: array[64, byte]
  copyMem(addr sigCopy[0], unsafeAddr signature[0], 64)
  sigCopy[63] = sigCopy[63] and 0x7F'u8

  # Use standard Ed25519 verification
  # Ed25519 public key is 32 bytes, signature is 64 bytes
  # libsodium accepts NULL message pointer when msgLen is 0
  var msgPtr: ptr byte = nil
  if message.len > 0:
    msgPtr = unsafeAddr message[0]
  let rc = crypto_sign_ed25519_verify_detached(
    addr sigCopy[0],
    msgPtr,
    culonglong(message.len),
    addr edwardsKey[0]
  )
  return rc == 0

proc generateSignalKeyPair*(): KeyPair {.gcsafe.} =
  initSodium()
  result = generateKeyPair()
