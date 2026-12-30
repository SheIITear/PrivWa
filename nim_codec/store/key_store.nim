## Authentication credentials & key storage.
##
## Split into two independent on-disk stores so credential updates (rare) never
## rewrite the session table (frequently mutated) and vice versa:
##   - `creds.json`  — small credential blob (Noise/identity/prekey, registration,
##                     JID, ADV device identity). Written via StoreFlusher.
##   - `ks_sessions/` — ShardedKv of JID -> base64 session data; only dirty
##                      shards are rewritten (O(N/shards), atomic).
##
## Both stay hot in memory and reload cleanly on startup.

import std/[json, os, base64, options]
import ../crypto/noise
import ../crypto/signal
import coalesced_store, sharded_kv

type
  KeyStore* = ref object
    storePath*: string
    noiseKeyPair*: KeyPair
    identityKeyPair*: KeyPair
    signedPreKeyPair*: KeyPair
    signedPreKeyId*: uint32
    signedPreKeySig*: seq[byte]
    registrationId*: uint32
    advSecretKey*: seq[byte]
    me*: string               ## Our JID
    pushName*: string         ## Display name
    platform*: string
    phoneId*: string
    sessionKv*: ShardedKv     ## JID -> base64 session data (sharded)
    initialized*: bool
    ## ADV device identity fields (from pairing)
    advDetails*: seq[byte]
    advAccountSignature*: seq[byte]
    advAccountSignatureKey*: seq[byte]
    advDeviceSignature*: seq[byte]
    ## ClientPayload login fields / pairing metadata
    loginCounter*: uint32       ## ClientPayload.lc (login counter)
    connectAttemptCount*: uint32 ## ClientPayload.connectAttemptCount
    mdSessionId*: string        ## base64(sha256(accountSignatureKey || '_' || identityPub))
    primaryIdentityKey*: seq[byte] ## Primary device identity (ADV accountSignatureKey)
    ## Session resume (Noise_IK resume handshake) + LID login state
    serverStaticKey*: seq[byte] ## Cached server static key from the leaf certificate
    certChain*: seq[byte]       ## Cached server certificate chain
    subscriptionSyncPayload*: seq[byte] ## client-props.subscriptionSyncPayload
    ownLid*: string             ## Own LID device JID (e.g. "123:2@lid")
    loginAsPnFallback*: bool    ## Force PN login after a rejected LID login
    loginUsedLid*: bool         ## Transient: last ClientPayload was built for LID login
    flusher*: StoreFlusher

proc newKeyStore*(storePath: string): KeyStore =
  result = KeyStore(
    storePath: storePath,
    initialized: false,
  )
  result.sessionKv = newShardedKv(storePath / "ks_sessions")

proc credsFilePath(ks: KeyStore): string =
  ks.storePath / "creds.json"

proc toBase64(data: openArray[byte]): string =
  encode(data)

proc fromBase64(s: string): seq[byte] =
  cast[seq[byte]](decode(s))

proc save*(ks: KeyStore)

proc serialize*(ks: KeyStore): string =
  ## Build the creds.json snapshot (single authoritative schema for save/load).
  $(%*{
    "noisePrivateKey": toBase64(ks.noiseKeyPair.privateKey),
    "noisePublicKey": toBase64(ks.noiseKeyPair.publicKey),
    "identityPrivateKey": toBase64(ks.identityKeyPair.privateKey),
    "identityPublicKey": toBase64(ks.identityKeyPair.publicKey),
    "signedPreKeyPrivate": toBase64(ks.signedPreKeyPair.privateKey),
    "signedPreKeyPublic": toBase64(ks.signedPreKeyPair.publicKey),
    "signedPreKeyId": int(ks.signedPreKeyId),
    "signedPreKeySig": toBase64(ks.signedPreKeySig),
    "registrationId": int(ks.registrationId),
    "advSecretKey": toBase64(ks.advSecretKey),
    "me": ks.me,
    "pushName": ks.pushName,
    "platform": ks.platform,
    "phoneId": ks.phoneId,
    "initialized": ks.initialized,
    "advDetails": toBase64(ks.advDetails),
    "advAccountSignature": toBase64(ks.advAccountSignature),
    "advAccountSignatureKey": toBase64(ks.advAccountSignatureKey),
    "advDeviceSignature": toBase64(ks.advDeviceSignature),
    "loginCounter": int(ks.loginCounter),
    "connectAttemptCount": int(ks.connectAttemptCount),
    "mdSessionId": ks.mdSessionId,
    "primaryIdentityKey": toBase64(ks.primaryIdentityKey),
    "serverStaticKey": toBase64(ks.serverStaticKey),
    "certChain": toBase64(ks.certChain),
    "subscriptionSyncPayload": toBase64(ks.subscriptionSyncPayload),
    "ownLid": ks.ownLid,
    "loginAsPnFallback": ks.loginAsPnFallback,
  })

proc saveNow*(ks: KeyStore) =
  ## Synchronous credential + session write (disconnect / explicit save).
  createDir(ks.storePath)
  let tmp = ks.credsFilePath & ".tmp"
  writeFile(tmp, ks.serialize())
  moveFile(tmp, ks.credsFilePath)
  discard ks.sessionKv.flushSync()

proc loadKey(data: seq[byte]): array[32, byte] =
  if data.len >= 32:
    copyMem(addr result[0], unsafeAddr data[0], 32)

proc load*(ks: KeyStore): bool =
  ## Load credentials from creds.json and sessions from sharded KV.
  if not fileExists(ks.credsFilePath):
    return false

  try:
    let keysJson = parseJson(readFile(ks.credsFilePath))

    ks.noiseKeyPair = KeyPair(
      privateKey: loadKey(fromBase64(keysJson["noisePrivateKey"].getStr)),
      publicKey: loadKey(fromBase64(keysJson["noisePublicKey"].getStr)),
    )
    ks.identityKeyPair = KeyPair(
      privateKey: loadKey(fromBase64(keysJson["identityPrivateKey"].getStr)),
      publicKey: loadKey(fromBase64(keysJson["identityPublicKey"].getStr)),
    )
    ks.signedPreKeyPair = KeyPair(
      privateKey: loadKey(fromBase64(keysJson["signedPreKeyPrivate"].getStr)),
      publicKey: loadKey(fromBase64(keysJson["signedPreKeyPublic"].getStr)),
    )
    ks.signedPreKeyId = uint32(keysJson["signedPreKeyId"].getInt)
    ks.signedPreKeySig = fromBase64(keysJson["signedPreKeySig"].getStr)
    ks.registrationId = uint32(keysJson["registrationId"].getInt)
    ks.advSecretKey = fromBase64(keysJson["advSecretKey"].getStr)
    ks.me = keysJson["me"].getStr
    ks.pushName = keysJson["pushName"].getStr
    ks.platform = keysJson["platform"].getStr
    ks.phoneId = keysJson["phoneId"].getStr
    ks.initialized = keysJson["initialized"].getBool

    if keysJson.hasKey("advDetails"):
      ks.advDetails = fromBase64(keysJson["advDetails"].getStr)
    if keysJson.hasKey("advAccountSignature"):
      ks.advAccountSignature = fromBase64(keysJson["advAccountSignature"].getStr)
    if keysJson.hasKey("advAccountSignatureKey"):
      ks.advAccountSignatureKey = fromBase64(keysJson["advAccountSignatureKey"].getStr)
    if keysJson.hasKey("advDeviceSignature"):
      ks.advDeviceSignature = fromBase64(keysJson["advDeviceSignature"].getStr)
    if keysJson.hasKey("loginCounter"):
      ks.loginCounter = uint32(keysJson["loginCounter"].getInt)
    if keysJson.hasKey("connectAttemptCount"):
      ks.connectAttemptCount = uint32(keysJson["connectAttemptCount"].getInt)
    if keysJson.hasKey("mdSessionId"):
      ks.mdSessionId = keysJson["mdSessionId"].getStr
    if keysJson.hasKey("primaryIdentityKey"):
      ks.primaryIdentityKey = fromBase64(keysJson["primaryIdentityKey"].getStr)
    if keysJson.hasKey("serverStaticKey"):
      ks.serverStaticKey = fromBase64(keysJson["serverStaticKey"].getStr)
    if keysJson.hasKey("certChain"):
      ks.certChain = fromBase64(keysJson["certChain"].getStr)
    if keysJson.hasKey("subscriptionSyncPayload"):
      ks.subscriptionSyncPayload = fromBase64(keysJson["subscriptionSyncPayload"].getStr)
    if keysJson.hasKey("ownLid"):
      ks.ownLid = keysJson["ownLid"].getStr
    if keysJson.hasKey("loginAsPnFallback"):
      ks.loginAsPnFallback = keysJson["loginAsPnFallback"].getBool

    discard ks.sessionKv.load()
    return true
  except CatchableError:
    return false

proc initialize*(ks: KeyStore, pushName: string) =
  ## Initialize with fresh keys
  initSodium()

  ks.noiseKeyPair = generateKeyPair()
  ks.identityKeyPair = generateSignalKeyPair()
  ks.signedPreKeyPair = generateSignalKeyPair()
  ks.signedPreKeyId = 1
  var signedPreKeyWithType: seq[byte] = @[5'u8]
  signedPreKeyWithType.add(@(ks.signedPreKeyPair.publicKey))
  ks.signedPreKeySig = curveSign(ks.identityKeyPair.privateKey, signedPreKeyWithType)
  let regBytes = randomBytes(4)
  ks.registrationId = (uint32(regBytes[0]) shl 24) or
    (uint32(regBytes[1]) shl 16) or
    (uint32(regBytes[2]) shl 8) or
    uint32(regBytes[3])
  ks.advSecretKey = randomBytes(32)
  ks.pushName = pushName
  ks.platform = "nim-client"
  ks.phoneId = ""
  ks.initialized = false

  ks.save()

proc markInitialized*(ks: KeyStore, myJid: string, platform: string = "") =
  ks.me = myJid
  if platform.len > 0:
    ks.platform = platform
  ks.initialized = true
  ks.save()

proc putSession*(ks: KeyStore, jid, data: string) =
  ks.sessionKv.put(jid, $(%data))

proc getSession*(ks: KeyStore, jid: string): string =
  let v = ks.sessionKv.get(jid)
  if v.isSome: parseJson(v.get()).getStr else: ""

proc save*(ks: KeyStore) =
  if ks.flusher != nil:
    ks.flusher.markStoreDirty("keys")
  else:
    ks.saveNow()
