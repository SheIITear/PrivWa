## Pure Nim FIPS 203 ML-KEM-512 (k=2, eta1=3, eta2=2, du=10, dv=4).
## Uses OpenSSL libcrypto only for SHA3/SHAKE hashing and libsodium for RNG.
## No OpenSSL 3.5 ML-KEM EVP dependency (works on Debian bookworm OpenSSL 3.0).

type Poly = array[256, int64]

const
  Q = 3329'i64
  K = 2
  ETA1 = 3
  ETA2 = 2
  INV128 = 3303'i64  # 128^-1 mod 3329

proc powmod(b, e: int64): int64 =
  var b = b mod Q
  var e = e
  var r = 1'i64
  while e > 0:
    if (e and 1) == 1:
      r = (r * b) mod Q
    b = (b * b) mod Q
    e = e shr 1
  result = r

proc bitrev7(x: int): int =
  var v = x
  for _ in 0 ..< 7:
    result = (result shl 1) or (v and 1)
    v = v shr 1

proc modQ(x: int64): int64 =
  let r = x mod Q
  if r < 0: r + Q else: r

# ---- Hashing / XOF via OpenSSL EVP ----

proc EVP_Digest(data: pointer, count: csize_t, md: pointer, size: ptr cuint, typ: pointer, impl: pointer): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_MD_CTX_new(): pointer {.importc, header: "<openssl/evp.h>".}
proc EVP_MD_CTX_free(ctx: pointer) {.importc, header: "<openssl/evp.h>".}
proc EVP_DigestInit_ex(ctx: pointer, typ: pointer, impl: pointer): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_DigestUpdate(ctx: pointer, d: pointer, cnt: csize_t): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_DigestFinalXOF(ctx: pointer, outBuf: pointer, len: csize_t): cint {.importc, header: "<openssl/evp.h>".}
proc EVP_sha3_256(): pointer {.importc, header: "<openssl/evp.h>".}
proc EVP_sha3_512(): pointer {.importc, header: "<openssl/evp.h>".}
proc EVP_shake128(): pointer {.importc, header: "<openssl/evp.h>".}
proc EVP_shake256(): pointer {.importc, header: "<openssl/evp.h>".}
proc randombytes_buf(buf: pointer, size: csize_t) {.importc, header: "<sodium.h>".}

proc shaFixed(mdAlg: pointer, data: openArray[byte], outLen: int): seq[byte] =
  result = newSeq[byte](outLen)
  var sz: cuint = 0
  let p = if data.len > 0: unsafeAddr data[0] else: nil
  discard EVP_Digest(p, data.len.csize_t, addr result[0], addr sz, mdAlg, nil)

proc shakeXof(mdAlg: pointer, data: openArray[byte], outLen: int): seq[byte] =
  result = newSeq[byte](outLen)
  let ctx = EVP_MD_CTX_new()
  if ctx == nil: raise newException(IOError, "EVP_MD_CTX_new failed")
  discard EVP_DigestInit_ex(ctx, mdAlg, nil)
  if data.len > 0:
    discard EVP_DigestUpdate(ctx, unsafeAddr data[0], data.len.csize_t)
  if outLen > 0:
    discard EVP_DigestFinalXOF(ctx, addr result[0], outLen.csize_t)
  EVP_MD_CTX_free(ctx)

proc sha3_256(b: openArray[byte]): seq[byte] = shaFixed(EVP_sha3_256(), b, 32)
proc sha3_512(b: openArray[byte]): seq[byte] = shaFixed(EVP_sha3_512(), b, 64)
proc G(b: openArray[byte]): tuple[rho, sigma: seq[byte]] =
  let h = sha3_512(b)
  (h[0 .. 31], h[32 .. 63])
proc H(b: openArray[byte]): seq[byte] = sha3_256(b)
proc J(b: openArray[byte]): seq[byte] = shakeXof(EVP_shake256(), b, 32)
proc PRF(eta: int, s: seq[byte], nonce: int): seq[byte] =
  var inp = newSeq[byte](33)
  copyMem(addr inp[0], unsafeAddr s[0], 32)
  inp[32] = byte(nonce)
  shakeXof(EVP_shake256(), inp, 64 * eta)

# ---- Polynomial arithmetic ----

proc ntt(f: Poly): Poly =
  result = f
  var k = 1
  var length = 128
  while length >= 2:
    var start = 0
    while start < 256:
      let zeta = powmod(17, bitrev7(k))
      k += 1
      for j in start ..< start + length:
        let t = (zeta * result[j + length]) mod Q
        let a = result[j]
        result[j + length] = modQ(a - t)
        result[j] = (a + t) mod Q
      start += 2 * length
    length = length shr 1

proc intt(f: Poly): Poly =
  result = f
  var k = 127
  var length = 2
  while length <= 128:
    var start = 0
    while start < 256:
      let zeta = powmod(17, bitrev7(k))
      k -= 1
      for j in start ..< start + length:
        let t = result[j]
        result[j] = (t + result[j + length]) mod Q
        result[j + length] = modQ(zeta * (result[j + length] - t))
      start += 2 * length
    length = length shl 1
  for i in 0 ..< 256:
    result[i] = (result[i] * INV128) mod Q

proc basemul(a, b: Poly): Poly =
  for i in 0 ..< 128:
    let gam = powmod(17, 2 * bitrev7(i) + 1)
    let a0 = a[2*i]
    let a1 = a[2*i+1]
    let b0 = b[2*i]
    let b1 = b[2*i+1]
    result[2*i] = modQ(a0*b0 + a1*b1*gam)
    result[2*i+1] = modQ(a0*b1 + a1*b0)

proc addPoly(a, b: Poly): Poly =
  for i in 0 ..< 256:
    result[i] = (a[i] + b[i]) mod Q

# ---- Sampling & encoding ----

proc sampleNtt(buf: seq[byte]): Poly =
  var count = 0
  var i = 0
  while count < 256 and i + 2 < buf.len:
    let d1 = int(buf[i]) or ((int(buf[i+1]) and 0xF) shl 8)
    let d2 = (int(buf[i+1]) shr 4) or (int(buf[i+2]) shl 4)
    i += 3
    if d1 < Q:
      result[count] = int64(d1)
      count += 1
    if d2 < Q and count < 256:
      result[count] = int64(d2)
      count += 1
  if count != 256:
    raise newException(ValueError, "sampleNtt insufficient bytes")

proc xof(rho: seq[byte], j, i: int): Poly =
  var inp = newSeq[byte](34)
  copyMem(addr inp[0], unsafeAddr rho[0], 32)
  inp[32] = byte(j)
  inp[33] = byte(i)
  sampleNtt(shakeXof(EVP_shake128(), inp, 4096))

proc popcountRange(buf: openArray[byte], startBit, nbits: int): int =
  for b in 0 ..< nbits:
    let pos = startBit + b
    if ((int(buf[pos shr 3]) shr (pos and 7)) and 1) == 1:
      result += 1

proc cbd(buf: seq[byte], eta: int): Poly =
  for i in 0 ..< 256:
    let a = popcountRange(buf, 2*eta*i, eta)
    let b = popcountRange(buf, 2*eta*i + eta, eta)
    result[i] = modQ(int64(a - b))

proc byteEncode(f: Poly, d: int): seq[byte] =
  result = newSeq[byte](32 * d)
  let mask = (1'i64 shl d) - 1
  var bitpos = 0
  for i in 0 ..< 256:
    let v = f[i] and mask
    for b in 0 ..< d:
      if ((v shr b) and 1) == 1:
        result[bitpos shr 3] = result[bitpos shr 3] or byte(1 shl (bitpos and 7))
      bitpos += 1

proc byteDecode(buf: openArray[byte], offset, d: int): Poly =
  var bitpos = offset * 8
  let mask = (1'i64 shl d) - 1
  for i in 0 ..< 256:
    var v = 0'i64
    for b in 0 ..< d:
      v = v or ((int64(buf[bitpos shr 3]) shr (bitpos and 7)) and 1) shl b
      bitpos += 1
    if d == 12 and v >= Q:
      v = v mod Q
    result[i] = v and mask

proc compressVal(x: int64, d: int): int64 =
  let xq = modQ(x)
  let num = (xq shl d) + Q div 2
  (num div Q) mod (1'i64 shl d)

proc decompressVal(y: int64, d: int): int64 =
  ((y * Q) + (1'i64 shl (d - 1))) div (1'i64 shl d)

# ---- ML-KEM-512 internals ----

proc kgenInternal(d: seq[byte]): tuple[ek, dkPke: seq[byte]] =
  let g = G(d & @[byte(K)])
  let rho = g.rho
  let sigma = g.sigma
  var A: array[2, array[2, Poly]]
  for i in 0 ..< K:
    for j in 0 ..< K:
      A[i][j] = xof(rho, j, i)
  var sHat: array[2, Poly]
  var eHat: array[2, Poly]
  for i in 0 ..< K:
    sHat[i] = ntt(cbd(PRF(ETA1, sigma, i), ETA1))
  for i in 0 ..< K:
    eHat[i] = ntt(cbd(PRF(ETA1, sigma, K + i), ETA1))
  var tHat: array[2, Poly]
  for i in 0 ..< K:
    var acc: Poly
    for j in 0 ..< K:
      acc = addPoly(acc, basemul(A[i][j], sHat[j]))
    tHat[i] = addPoly(acc, eHat[i])
  var ek: seq[byte] = @[]
  var dkPke: seq[byte] = @[]
  for i in 0 ..< K: ek.add(byteEncode(tHat[i], 12))
  ek.add(rho)
  for i in 0 ..< K: dkPke.add(byteEncode(sHat[i], 12))
  result = (ek, dkPke)

proc pkeEncrypt(ek: seq[byte], m: seq[byte], r: seq[byte]): seq[byte] =
  var tHat: array[2, Poly]
  for i in 0 ..< K:
    tHat[i] = byteDecode(ek, 384*i, 12)
  let rho = ek[768 .. 799]
  var B: array[2, array[2, Poly]]
  for i in 0 ..< K:
    for j in 0 ..< K:
      B[i][j] = xof(rho, i, j)
  var yHat: array[2, Poly]
  var e1: array[2, Poly]
  for i in 0 ..< K:
    yHat[i] = ntt(cbd(PRF(ETA1, r, i), ETA1))
  for i in 0 ..< K:
    e1[i] = cbd(PRF(ETA2, r, K + i), ETA2)
  let e2 = cbd(PRF(ETA2, r, 2*K), ETA2)

  var u: array[2, Poly]
  for i in 0 ..< K:
    var acc: Poly
    for j in 0 ..< K:
      acc = addPoly(acc, basemul(B[i][j], yHat[j]))
    u[i] = addPoly(intt(acc), e1[i])

  var accV: Poly
  for j in 0 ..< K:
    accV = addPoly(accV, basemul(tHat[j], yHat[j]))
  let vIntt = intt(accV)
  let mPolyRaw = byteDecode(m, 0, 1)
  var v: Poly
  for i in 0 ..< 256:
    v[i] = modQ(vIntt[i] + e2[i] + decompressVal(mPolyRaw[i], 1))

  var c1: seq[byte] = @[]
  for i in 0 ..< K:
    var comp: Poly
    for j in 0 ..< 256: comp[j] = compressVal(u[i][j], 10)
    c1.add(byteEncode(comp, 10))
  var compV: Poly
  for j in 0 ..< 256: compV[j] = compressVal(v[j], 4)
  result = c1 & byteEncode(compV, 4)

proc pkeDecrypt(dkPke: seq[byte], c: seq[byte]): seq[byte] =
  var uHat: array[2, Poly]
  for i in 0 ..< K:
    let uDec = byteDecode(c, 320*i, 10)
    var u: Poly
    for j in 0 ..< 256: u[j] = decompressVal(uDec[j], 10)
    uHat[i] = ntt(u)
  let vDec = byteDecode(c, 320*K, 4)
  var v: Poly
  for j in 0 ..< 256: v[j] = decompressVal(vDec[j], 4)

  var sHat: array[2, Poly]
  for i in 0 ..< K:
    sHat[i] = byteDecode(dkPke, 384*i, 12)

  var acc: Poly
  for i in 0 ..< K:
    acc = addPoly(acc, basemul(sHat[i], uHat[i]))
  let inner = intt(acc)
  var w: Poly
  for i in 0 ..< 256:
    w[i] = compressVal(modQ(v[i] - inner[i]), 1)
  result = byteEncode(w, 1)

proc mlkemKeygen*(): tuple[ek, dk: seq[byte]] =
  var d = newSeq[byte](32)
  var z = newSeq[byte](32)
  randombytes_buf(addr d[0], 32)
  randombytes_buf(addr z[0], 32)
  let (ek, dkPke) = kgenInternal(d)
  result = (ek, dkPke & ek & H(ek) & z)

proc mlkemDecaps*(dk, c: openArray[byte]): seq[byte] =
  if dk.len != 1632 or c.len != 768:
    raise newException(ValueError, "invalid mlkem512 key/ciphertext size")
  let dkSeq = @dk
  let cSeq = @c
  let dkPke = dkSeq[0 .. 767]
  let ek = dkSeq[768 .. 1567]
  let h = dkSeq[1568 .. 1599]
  let z = dkSeq[1600 .. 1631]
  let m2 = pkeDecrypt(dkPke, cSeq)
  let g = G(m2 & h)
  let c2 = pkeEncrypt(ek, m2, g.sigma)
  if c2 == cSeq:
    result = g.rho
  else:
    result = J(z & cSeq)
