## Noise Protocol Framework implementation for WhatsApp
## Implements Noise_XX_25519_AESGCM_SHA256


# We use raw C bindings for libsodium since the Nim wrapper may not expose everything
# Sodium C bindings
proc sodium_init(): cint {.importc, header: "<sodium.h>".}
proc crypto_scalarmult_curve25519(q: ptr byte, n: ptr byte,
  p: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_scalarmult_curve25519_base(q: ptr byte,
  n: ptr byte): cint {.importc, header: "<sodium.h>".}
proc crypto_hash_sha256(hash: ptr byte, input: ptr byte,
  inputLen: culonglong): cint {.importc, header: "<sodium.h>".}
proc randombytes_buf(buf: ptr byte, size: csize_t) {.importc, header: "<sodium.h>".}

type
  EVP_CIPHER_CTX = object

proc EVP_CIPHER_CTX_new(): ptr EVP_CIPHER_CTX {.importc, header: "<openssl/evp.h>".}
proc EVP_CIPHER_CTX_free(ctx: ptr EVP_CIPHER_CTX) {.importc, header: "<openssl/evp.h>".}
proc EVP_aes_256_gcm(): pointer {.importc, header: "<openssl/evp.h>".}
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
proc EVP_CIPHER_CTX_ctrl(ctx: ptr EVP_CIPHER_CTX, cmd: cint, p1: cint, p2: pointer): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_CIPHER_CTX_reset(ctx: ptr EVP_CIPHER_CTX): cint {.importc, header: "<openssl/evp.h>".}
proc HMAC(evpMd: pointer, key: pointer, keyLen: cint, data: pointer, dataLen: csize_t,
          md: ptr byte, mdLen: ptr cuint): ptr byte {.importc, header: "<openssl/hmac.h>".}
proc EVP_sha256(): pointer {.importc, header: "<openssl/evp.h>".}

const
  EVP_CTRL_GCM_SET_IVLEN = 0x9
  EVP_CTRL_GCM_GET_TAG = 0x10
  EVP_CTRL_GCM_SET_TAG = 0x11

const
  KeySize* = 32
  NonceSize* = 12  # AES-GCM nonce
  TagSize* = 16    # AES-GCM tag
  HashSize* = 32   # SHA-256
  DHSize* = 32     # X25519

type
  KeyPair* = object
    privateKey*: array[DHSize, byte]
    publicKey*: array[DHSize, byte]

  NoiseState* = ref object
    ## Noise protocol handshake state
    h*: array[HashSize, byte]       ## Handshake hash
    ck*: array[HashSize, byte]      ## Chaining key
    key*: array[KeySize, byte]      ## Encryption key
    counter*: uint32                ## Message counter
    hasKey*: bool                   ## Whether encryption key is set
    localStatic*: KeyPair           ## Our static key pair
    localEphemeral*: KeyPair        ## Our ephemeral key pair
    remoteStatic*: array[DHSize, byte]    ## Remote static public key
    remoteEphemeral*: array[DHSize, byte] ## Remote ephemeral public key
    handshakeComplete*: bool
    encKey*: array[KeySize, byte]   ## Post-handshake encrypt key
    decKey*: array[KeySize, byte]   ## Post-handshake decrypt key
    encCounter*: uint32
    decCounter*: uint32

  NoiseHandshake* = ref object
    state*: NoiseState

var sodiumInitialized {.threadvar.}: bool

proc initSodium*() {.gcsafe.} =
  if not sodiumInitialized:
    if sodium_init() < 0:
      raise newException(OSError, "Failed to initialize libsodium")
    sodiumInitialized = true

proc generateKeyPair*(): KeyPair {.gcsafe.} =
  ## Generate a new X25519 key pair
  initSodium()
  randombytes_buf(addr result.privateKey[0], csize_t(DHSize))
  discard crypto_scalarmult_curve25519_base(addr result.publicKey[0],
    addr result.privateKey[0])

proc sha256*(data: openArray[byte]): array[HashSize, byte] {.gcsafe.} =
  initSodium()
  if data.len > 0:
    discard crypto_hash_sha256(addr result[0], unsafeAddr data[0], culonglong(data.len))
  else:
    var empty: byte = 0
    discard crypto_hash_sha256(addr result[0], addr empty, 0)

proc hmacSha256*(key: openArray[byte], data: openArray[byte]): array[HashSize, byte] {.gcsafe.} =
  ## HMAC-SHA256 via OpenSSL's single-pass HMAC() (no intermediate allocations).
  var mdLen = cuint(HashSize)
  let keyPtr = if key.len > 0: unsafeAddr key[0] else: nil
  let dataPtr = if data.len > 0: unsafeAddr data[0] else: nil
  let hmacOut = HMAC(EVP_sha256(), keyPtr, key.len.cint, dataPtr, csize_t(data.len),
                     addr result[0], addr mdLen)
  if hmacOut == nil:
    raise newException(CatchableError, "HMAC-SHA256 failed")

proc hkdfExtract*(salt: openArray[byte], ikm: openArray[byte]): array[HashSize, byte] =
  ## HKDF-SHA256 extract: PRK = HMAC-SHA256(salt, IKM)
  result = hmacSha256(salt, ikm)

proc hkdfExpand*(prk: openArray[byte], info: openArray[byte], length: int): seq[byte] =
  ## HKDF-SHA256 expand (Noise always uses empty info and length <= 64)
  result = newSeqOfCap[byte](length)
  var prev: array[HashSize, byte]
  var havePrev = false
  var counter: byte = 1
  var input: seq[byte] = newSeqOfCap[byte](HashSize + info.len + 1)

  while result.len < length:
    input.setLen(0)
    if havePrev:
      input.add(prev)
    input.add(info)
    input.add(counter)
    prev = hmacSha256(prk, input)
    havePrev = true
    for b in prev:
      result.add(b)
      if result.len >= length:
        break
    inc counter

  result.setLen(length)

proc hkdf*(salt: openArray[byte], ikm: openArray[byte], info: openArray[byte] = @[], length: int = 64): seq[byte] =
  ## Full HKDF-SHA256: PRK = HMAC(salt, ikm); OKM = HMAC(PRK, info || 0x01 ...).
  let prk = hkdfExtract(salt, ikm)
  return hkdfExpand(prk, info, length)

proc dh*(privateKey: array[DHSize, byte], publicKey: array[DHSize, byte]): array[DHSize, byte] =
  ## X25519 Diffie-Hellman
  initSodium()
  discard crypto_scalarmult_curve25519(addr result[0],
    unsafeAddr privateKey[0], unsafeAddr publicKey[0])

## Thread-local cached EVP_CIPHER_CTX: avoids malloc/free per frame on the
## hot Noise transport path (the event loop calls these synchronously).
var tlsEncCtx {.threadvar.}: ptr EVP_CIPHER_CTX
var tlsDecCtx {.threadvar.}: ptr EVP_CIPHER_CTX

proc getEncCtx(): ptr EVP_CIPHER_CTX =
  if tlsEncCtx == nil:
    tlsEncCtx = EVP_CIPHER_CTX_new()
  if tlsEncCtx == nil:
    raise newException(CatchableError, "AES-GCM context allocation failed")
  discard EVP_CIPHER_CTX_reset(tlsEncCtx)
  tlsEncCtx

proc getDecCtx(): ptr EVP_CIPHER_CTX =
  if tlsDecCtx == nil:
    tlsDecCtx = EVP_CIPHER_CTX_new()
  if tlsDecCtx == nil:
    raise newException(CatchableError, "AES-GCM context allocation failed")
  discard EVP_CIPHER_CTX_reset(tlsDecCtx)
  tlsDecCtx

proc aesgcmEncrypt*(key: array[KeySize, byte], nonce: array[NonceSize, byte],
                     plaintext: openArray[byte], ad: openArray[byte]): seq[byte] =
  ## AES-256-GCM encrypt with reused cipher context
  let ctx = getEncCtx()
  result = newSeq[byte](plaintext.len + TagSize)
  var outLen = 0.cint
  var finalLen = 0.cint
  var aadLen = 0.cint
  var tag: array[TagSize, byte]

  if EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nil, nil, nil) != 1:
    raise newException(CatchableError, "AES-GCM encryption init failed")
  if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NonceSize.cint, nil) != 1:
    raise newException(CatchableError, "AES-GCM set IV length failed")
  if EVP_EncryptInit_ex(ctx, nil, nil, unsafeAddr key[0], unsafeAddr nonce[0]) != 1:
    raise newException(CatchableError, "AES-GCM key/nonce init failed")

  if ad.len > 0:
    if EVP_EncryptUpdate(ctx, nil, addr aadLen, unsafeAddr ad[0], ad.len.cint) != 1:
      raise newException(CatchableError, "AES-GCM AAD encrypt failed")

  if plaintext.len > 0:
    if EVP_EncryptUpdate(ctx, addr result[0], addr outLen, unsafeAddr plaintext[0], plaintext.len.cint) != 1:
      raise newException(CatchableError, "AES-GCM encryption failed")
  let finalOutPtr = if outLen < result.len: addr result[outLen] else: nil
  if EVP_EncryptFinal_ex(ctx, finalOutPtr, addr finalLen) != 1:
    raise newException(CatchableError, "AES-GCM final encryption failed")
  if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TagSize.cint, addr tag[0]) != 1:
    raise newException(CatchableError, "AES-GCM tag extraction failed")

  let totalLen = outLen + finalLen
  result.setLen(totalLen + TagSize)
  for i in 0..<TagSize:
    result[totalLen + i] = tag[i]

proc aesgcmDecrypt*(key: array[KeySize, byte], nonce: array[NonceSize, byte],
                     ciphertext: openArray[byte], ad: openArray[byte]): seq[byte] =
  ## AES-256-GCM decrypt with reused cipher context (zero-copy body/tag views)
  if ciphertext.len < TagSize:
    raise newException(CatchableError, "ciphertext too short")

  let ctx = getDecCtx()
  let cipherLen = ciphertext.len - TagSize
  result = newSeq[byte](cipherLen)
  var outLen = 0.cint
  var finalLen = 0.cint
  var aadLen = 0.cint

  if EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nil, nil, nil) != 1:
    raise newException(CatchableError, "AES-GCM decryption init failed")
  if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NonceSize.cint, nil) != 1:
    raise newException(CatchableError, "AES-GCM set IV length failed")
  if EVP_DecryptInit_ex(ctx, nil, nil, unsafeAddr key[0], unsafeAddr nonce[0]) != 1:
    raise newException(CatchableError, "AES-GCM key/nonce init failed")

  if ad.len > 0:
    if EVP_DecryptUpdate(ctx, nil, addr aadLen, unsafeAddr ad[0], ad.len.cint) != 1:
      raise newException(CatchableError, "AES-GCM AAD decrypt failed")

  if cipherLen > 0:
    if EVP_DecryptUpdate(ctx, addr result[0], addr outLen, unsafeAddr ciphertext[0], cipherLen.cint) != 1:
      raise newException(CatchableError, "AES-GCM decrypt update failed")
  if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TagSize.cint,
                         unsafeAddr ciphertext[cipherLen]) != 1:
    raise newException(CatchableError, "AES-GCM set tag failed")
  let finalOutPtr = if outLen < result.len: addr result[outLen] else: nil
  if EVP_DecryptFinal_ex(ctx, finalOutPtr, addr finalLen) != 1:
    raise newException(CatchableError, "AES-GCM decryption failed")
  result.setLen(outLen + finalLen)

proc makeNonce*(counter: uint32): array[NonceSize, byte] =
  ## Create AES-GCM nonce from counter (last 4 bytes are counter, big-endian)
  result = [0'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  result[8] = byte(counter shr 24)
  result[9] = byte((counter shr 16) and 0xFF)
  result[10] = byte((counter shr 8) and 0xFF)
  result[11] = byte(counter and 0xFF)

const
  ## Noise protocol mode strings (32 bytes, null-padded where needed)
  NoiseMode* = "Noise_XX_25519_AESGCM_SHA256\x00\x00\x00\x00"
  NoiseIKMode* = "Noise_IK_25519_AESGCM_SHA256\x00\x00\x00\x00"
  NoiseXXFallbackMode* = "Noise_XXfallback_25519_AESGCM_SHA256"

proc newNoiseState*(mode: string = NoiseMode): NoiseState =
  ## Initialize a Noise handshake state:
  ##   h = ck = mode when the mode string is 32 bytes, else SHA256(mode).
  ##   Example: h = "Noise_XX_25519_AESGCM_SHA256\0\0\0\0" (32 bytes verbatim)
  initSodium()
  result = NoiseState()

  # 32-byte mode strings are used verbatim; longer ones are SHA-256 hashed.
  let modeBytes = cast[seq[byte]](mode)
  if modeBytes.len == HashSize:
    copyMem(addr result.h[0], unsafeAddr modeBytes[0], HashSize)
  else:
    result.h = sha256(modeBytes)
  # ck (salt) = hash
  result.ck = result.h
  result.hasKey = false
  result.counter = 0
  result.handshakeComplete = false
  result.encCounter = 0
  result.decCounter = 0

proc mixHash*(state: NoiseState, data: openArray[byte]) =
  ## Mix data into handshake hash: h = SHA-256(h || data)
  var combined: seq[byte] = @[]
  for b in state.h: combined.add(b)
  for b in data: combined.add(b)
  state.h = sha256(combined)

proc mixKey*(state: NoiseState, inputKey: openArray[byte]) =
  ## Mix key material: HKDF-SHA256(salt = ck, ikm = inputKey, info = "", 64)
  ## -> new ck = out[0..32], cipher key = out[32..64]; reset AES-GCM counter.
  let expanded = hkdf(salt = state.ck, ikm = inputKey, info = @[], length = 64)
  copyMem(addr state.ck[0], unsafeAddr expanded[0], 32)
  copyMem(addr state.key[0], unsafeAddr expanded[32], 32)
  state.hasKey = true
  state.counter = 0

proc encrypt*(state: NoiseState, plaintext: openArray[byte]): seq[byte] =
  ## Encrypt data during handshake
  if not state.hasKey:
    state.mixHash(plaintext)
    return @plaintext
  else:
    let nonce = makeNonce(state.counter)
    var ad: seq[byte] = @[]
    for b in state.h: ad.add(b)
    result = aesgcmEncrypt(state.key, nonce, plaintext, ad)
    state.mixHash(result)
    inc state.counter

proc decrypt*(state: NoiseState, ciphertext: openArray[byte]): seq[byte] =
  ## Decrypt data during handshake
  if not state.hasKey:
    state.mixHash(ciphertext)
    return @ciphertext
  else:
    let nonce = makeNonce(state.counter)
    var ad: seq[byte] = @[]
    for b in state.h: ad.add(b)
    result = aesgcmDecrypt(state.key, nonce, ciphertext, ad)
    state.mixHash(ciphertext)
    inc state.counter

proc split*(state: NoiseState) =
  ## Split the handshake state into transport keys:
  ##   HKDF-SHA256(salt = ck, ikm = "", info = "", 64) -> encKey || decKey
  let expanded = hkdf(salt = state.ck, ikm = @[], info = @[], length = 64)
  copyMem(addr state.encKey[0], unsafeAddr expanded[0], 32)
  copyMem(addr state.decKey[0], unsafeAddr expanded[32], 32)
  state.handshakeComplete = true
  state.encCounter = 0
  state.decCounter = 0

proc encryptPost*(state: NoiseState, plaintext: openArray[byte]): seq[byte] =
  ## Encrypt data after handshake completion
  let nonce = makeNonce(state.encCounter)
  result = aesgcmEncrypt(state.encKey, nonce, plaintext, @[])
  inc state.encCounter

proc decryptPost*(state: NoiseState, ciphertext: openArray[byte]): seq[byte] =
  ## Decrypt data after handshake completion
  let nonce = makeNonce(state.decCounter)
  result = aesgcmDecrypt(state.decKey, nonce, ciphertext, @[])
  inc state.decCounter

proc randomBytes*(size: int): seq[byte] {.gcsafe.} =
  initSodium()
  result = newSeq[byte](size)
  if size > 0:
    randombytes_buf(addr result[0], csize_t(size))
