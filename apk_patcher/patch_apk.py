#!/usr/bin/env python3
"""Static PrivWa APK patcher — patches WhatsApp APK itself, no Frida at runtime.

Produces & installs a self-contained WhatsApp build (2.27.2.2 splits) that talks
directly to PrivWa's WAN endpoint (Pinggy SSH tunnel `public_host` from /api/noise):
  * Patched base.apk:
      - Noise root CA public key patched in classes2.dex (+ DEX sha1/adler32 fixup)
      - Registration X25519 pubkey patched in classes12.dex (+ checksum fixup)
      - Pin-free network_security_config (replaces the pin-bearing NSC resource)
      - Java CertificateVerifier verify* methods no-opped in smali
      - classes17.dex: com.privwa.Overlay (draggable pink "PrivWa" bubble + server
        switcher menu with Fetch URL / Save & Apply / Save & Restart App)
      - assets/privwa/libprivwa_redirect.so: NDK-compiled native redirect library
        (hooks bionic __netdClientDispatch connect/sendto/sendmsg slots and
        redirects TCP ports 80/443/5222 from WhatsApp's own process to the WAN
        host:port — zero proxies, DNAT or iptables on Android). Bakes the build-time
        WAN target in as default (via PW_DEFAULT_IP_BE / PW_DEFAULT_PORT) so
        sockets are redirected from JNI_OnLoad without a startup race.
  * One smali hook in LX/005.onCreate() -> Overlay.init(this, wan_host_port)
  * Native reg pubkey patched on-device post-decompression inside SoLoader
    libs.spo (libwhatsapp.so and libwasafe.so), plus libwhatsappmerged.so TLS
    verify bypass.
  * Proper server root CA (CA:TRUE) installed into system + Conscrypt trust stores.
  * Seed 0-byte msgstore.db on first install (WhatsApp 2.27 opens existing-only on
    early passive login and creates the full schema once onboarding proceeds).

Overlay menu works live without root or su (calls JNI nativeSetTarget), so rotating
Pinggy domains can be swapped in seconds from the bubble.

Usage (run with python3 -S on machines with brokered sitecustomize shims):
  python3 patch_apk.py                 # build + install + native setup on device
  python3 patch_apk.py build           # only build patched APKs (no device changes)
  python3 patch_apk.py restore-stock   # uninstall patched & reinstall stock backup
  python3 patch_apk.py upload --input IN_DIR --out OUT_DIR [--api URL]
                                       # patch user-supplied stock base.apk (+ splits) -> privwa_patched_apks.zip
  python3 patch_apk.py install --dir OUT_DIR [--api URL]
                                       # install an already-built patched bundle + native/root-CA setup

Docker / Web UI (no WhatsApp APK bundled in image):
  Open the PrivWa dashboard -> APK Patcher tab -> upload stock base.apk (+ splits)
  -> download patched APK/zip. Patcher uses prebuilt/ compiled patch payloads
  (redirect .so, overlay dex, clean NSC) so container only needs python3, Java JRE,
  apktool, zipalign and apksigner (all Debian packages / official apktool jar).

WA Web connector shim (connect_private_server.js):
  Bundled on server at GET /connect_private_server.js (and repo web_shim/ folder).
  To pair WA Web to your PrivWa server via pairing code (no QR):
    1. Open https://web.whatsapp.com in Chrome, open DevTools Console.
    2. window.__waPrivConfig = { tunnel: 'http://<PUBLIC_HOST:PORT>' };
    3. Paste connect_private_server.js into console (allow helper popup).
    4. Click 'Log in with phone number' / 'Link with phone number instead', enter
       your phone number, and type the 8-character code on Android primary under
       Linked devices -> Link a device -> Link with phone number instead.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
STOCK_DIR = HERE / "stock"
BUILD_DIR = HERE / "build"
KS_DIR = Path(os.environ.get("PW_KEYSTORE_DIR") or str(HERE / "keystore"))
KS_PATH = KS_DIR / "privwa.keystore"
KS_PASS = "privwa123"

SERIAL = os.environ.get("ANDROID_SERIAL", "ylgy6hsg69cy99nf")
ADB = os.environ.get("ADB") or shutil.which("adb") or "/opt/homebrew/bin/adb"
API = os.environ.get("WA_SERVER_API", "http://127.0.0.1:4000").rstrip("/")

BT_DIR = Path(os.environ.get("ANDROID_BUILD_TOOLS", str(Path.home() / "Library/Android/sdk/build-tools/35.0.0")))
PLATFORM_DIR = Path(os.environ.get("ANDROID_PLATFORM", str(Path.home() / "Library/Android/sdk/platforms/android-35")))
PREBUILT_DIR = HERE / "prebuilt"


def _tool(name):
    cand = BT_DIR / name
    if cand.exists():
        return str(cand)
    return shutil.which(name) or name


AJAR = PLATFORM_DIR / "android.jar"
APKSIGNER = os.environ.get("APKSIGNER") or _tool("apksigner")
ZIPALIGN = os.environ.get("ZIPALIGN") or _tool("zipalign")
AAPT2 = os.environ.get("AAPT2") or _tool("aapt2")
D8 = _tool("d8")
NDK_CLANG = os.environ.get("NDK_CLANG") or str(next(
    Path.home().glob("Library/Android/sdk/ndk/*/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android28-clang"),
    Path("clang")
))

def _default_java_home():
    if os.environ.get("JAVA_HOME") and Path(os.environ["JAVA_HOME"]).exists():
        return os.environ["JAVA_HOME"]
    mac_jh = "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home"
    if Path(mac_jh).exists():
        return mac_jh
    jbin = shutil.which("java")
    return str(Path(jbin).resolve().parent.parent) if jbin else ""


JAVA_HOME = _default_java_home()
JAVA_BIN = Path(JAVA_HOME) / "bin"
KEYTOOL = JAVA_BIN / "keytool" if (JAVA_BIN / "keytool").exists() else Path(shutil.which("keytool") or "keytool")
JAVAC = JAVA_BIN / "javac" if (JAVA_BIN / "javac").exists() else Path(shutil.which("javac") or "javac")
APKTOOL = os.environ.get("APKTOOL") or shutil.which("apktool") or "/opt/homebrew/bin/apktool"

OLD_NOISE_ROOT = bytes.fromhex("142375574d0a587166aae71ebe516437c4a28b73e3695c6ce1f7f9545da8ee6b")
OLD_REG_PUB = bytes.fromhex("8e8c0f74c3ebc5d7a6865c6c3c843856b06121cce8ea774d22fb6f122512302d")

# Same Meta/WhatsApp IPv4 CIDR ranges as the WAN tunnel DNAT rules
META_V4 = [
    "57.144.0.0/14", "185.60.216.0/22", "179.60.192.0/22", "168.234.0.0/16",
    "163.70.128.0/17", "129.134.0.0/16", "102.132.0.0/16", "31.13.64.0/18",
    "157.240.0.0/16",
]

# Resource path inside base.apk that AndroidManifest.xml references via 0x7f18000b (networkSecurityConfig)
NSC_RESOURCE_ID = "0x7f18000b"


def run(cmd, check=True, capture=False, env=None):
    print("  $", " ".join(str(c) for c in cmd)[:200], flush=True)
    r = subprocess.run([str(c) for c in cmd], capture_output=capture, text=True, env=env, timeout=900)
    if check and r.returncode != 0:
        raise SystemExit(f"command failed ({r.returncode}): {cmd}\n{r.stdout}\n{r.stderr}")
    return r


def adb(*args, check=True):
    last = None
    for attempt in range(5):
        r = run([ADB, "-s", SERIAL, *args], check=False, capture=True)
        if r.returncode == 0:
            return r.stdout
        last = r
        import time as _t
        _t.sleep(1.5)
    if check:
        raise SystemExit(f"adb failed after retries: {args}\n{last.stdout}\n{last.stderr}")
    return last.stdout


def adb_su(cmd):
    import base64 as _b64
    b64 = _b64.b64encode(cmd.encode()).decode()
    return adb("shell", f"echo {b64} | base64 -d | su")


def fetch_server_config():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(API + "/api/noise", timeout=6) as r:
        d = json.load(r)
    pub = d.get("public_host")
    if not pub:
        raise SystemExit("[!] server has no WAN public_host — start Pinggy tunnel + mux first")
    host, port = pub.rsplit(":", 1)
    ip = socket.gethostbyname(host)
    ipobj = ipaddress_check(ip)
    if not ipobj:
        raise SystemExit(f"[!] WAN endpoint resolved to private/LAN IP {ip}")
    return d["ca_root_public"], d["registration_public"], pub, ip, int(port)


def ipaddress_check(ip):
    import ipaddress
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local)


def _arsc_string_pool(data, offset):
    ctype, hdr_size, csize = struct.unpack_from("<HHI", data, offset)
    assert ctype == 0x0001, "expected string pool chunk"
    count, _styles, flags, strings_start, _st = struct.unpack_from("<IIIII", data, offset + 8)
    utf8 = bool(flags & 0x100)
    offsets = [struct.unpack_from("<I", data, offset + hdr_size + i * 4)[0] for i in range(count)]
    base = offset + strings_start
    out = []
    for o in offsets:
        pos = base + o
        if utf8:
            b1 = data[pos]; pos += 1
            if b1 & 0x80: pos += 1
            b2 = data[pos]; pos += 1
            blen = b2
            if b2 & 0x80:
                blen = ((b2 & 0x7F) << 8) | data[pos]; pos += 1
            out.append(data[pos:pos + blen].decode("utf-8", "replace"))
        else:
            u16len = struct.unpack_from("<H", data, pos)[0]; pos += 2
            if u16len & 0x8000:
                u16len = ((u16len & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]; pos += 2
            out.append(data[pos:pos + u16len * 2].decode("utf-16-le", "replace"))
    return out


def _find_nsc_python(apk, target_id=0x7f18000b):
    with zipfile.ZipFile(apk) as z:
        data = z.read("resources.arsc")
    _t, hdr_size, chunk_size = struct.unpack_from("<HHI", data, 0)
    pos = hdr_size
    global_pool, packages = None, []
    while pos < chunk_size:
        ctype, _hsize, csize = struct.unpack_from("<HHI", data, pos)
        if ctype == 0x0001 and global_pool is None:
            global_pool = _arsc_string_pool(data, pos)
        elif ctype == 0x0200:
            packages.append(pos)
        pos += csize
    want_pkg, want_type, want_entry = (target_id >> 24) & 0xFF, (target_id >> 16) & 0xFF, target_id & 0xFFFF
    for pkg in packages:
        if struct.unpack_from("<I", data, pkg + 8)[0] != want_pkg:
            continue
        pkg_hdr = struct.unpack_from("<H", data, pkg + 2)[0]
        pos, end = pkg + pkg_hdr, pkg + struct.unpack_from("<I", data, pkg + 4)[0]
        while pos < end:
            ctype, hsize, csize = struct.unpack_from("<HHI", data, pos)
            if ctype == 0x0201 and data[pos + 8] == want_type:
                entries_start = struct.unpack_from("<I", data, pos + 16)[0]
                off = struct.unpack_from("<I", data, pos + hsize + want_entry * 4)[0]
                if off != 0xFFFFFFFF:
                    epos = pos + entries_start + off
                    esize = struct.unpack_from("<H", data, epos)[0]
                    dtype, ddata = struct.unpack_from("<BI", data, epos + esize + 3)
                    if dtype == 0x03:
                        return global_pool[ddata]
            pos += csize
    raise RuntimeError("NSC entry not found in resources.arsc")


def find_nsc_path(apk):
    try:
        return _find_nsc_python(apk)
    except Exception as e:
        print(f"  [warn] pure-Python NSC lookup failed ({e}); trying aapt2")
    try:
        out = run([AAPT2, "dump", "resources", apk], capture=True).stdout
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if NSC_RESOURCE_ID in line and i + 1 < len(lines):
                m = re.search(r"\(file\)\s+(\S+)\s+type=XML", lines[i + 1])
                if m:
                    return m.group(1)
    except Exception:
        pass
    raise SystemExit("[!] could not resolve networkSecurityConfig resource path")


def ensure_keystore():
    KS_DIR.mkdir(parents=True, exist_ok=True)
    if not KS_PATH.exists():
        run([KEYTOOL, "-genkeypair", "-keystore", KS_PATH, "-storepass", KS_PASS,
             "-keypass", KS_PASS, "-alias", "privwa", "-keyalg", "RSA",
             "-keysize", "2048", "-validity", "10000", "-dname", "CN=PrivWa"])


def build_overlay_dex():
    pre = PREBUILT_DIR / "overlay_classes.dex"
    if pre.exists():
        return pre
    classes = Path(tempfile.mkdtemp(prefix="jc_"))
    dexout = Path(tempfile.mkdtemp(prefix="dx_"))
    src = HERE / "overlay_src" / "com" / "privwa" / "Overlay.java"
    env = dict(os.environ, JAVA_HOME=JAVA_HOME)
    run([JAVAC, "-source", "1.8", "-target", "1.8", "-nowarn", "-cp", AJAR, "-d", classes, src], env=env)
    cls_files = list(classes.rglob("*.class"))
    run([D8, "--lib", AJAR, "--min-api", "23", "--output", dexout, *[str(p) for p in cls_files]], env=env)
    return dexout / "classes.dex"



REG_PUB_SENTINEL = b"PWREGPUB_SENTINEL_" + bytes(range(1, 33 - len(b"PWREGPUB_SENTINEL_")))


def build_native_redirect(wan_ip, wan_port, reg_pub_bytes=b""):
    import struct as _st
    pre = PREBUILT_DIR / "libprivwa_redirect.so"
    if pre.exists():
        data = pre.read_bytes()
    else:
        so_out = Path(tempfile.mkdtemp(prefix="pw_so_")) / "libprivwa_redirect.so"
        run([
            NDK_CLANG, "-shared", "-fPIC", "-O2",
            "-DPW_DEFAULT_IP_BE=0x13572468u", "-DPW_DEFAULT_PORT=54321",
            "-o", so_out, HERE / "native_src" / "redirect.c",
            "-landroid", "-llog", "-ldl",
        ])
        data = so_out.read_bytes()
    ip_be_le = int.from_bytes(socket.inet_aton(wan_ip), "little")
    ip_s, port_s = _st.pack("<I", 0x13572468), _st.pack("<I", 54321)
    if data.count(ip_s) != 1 or data.count(port_s) != 1:
        raise SystemExit("[!] prebuilt libprivwa_redirect.so ip/port sentinel mismatch")
    data = data.replace(ip_s, _st.pack("<I", ip_be_le)).replace(port_s, _st.pack("<I", int(wan_port)))
    if reg_pub_bytes:
        if data.count(REG_PUB_SENTINEL) != 1:
            raise SystemExit("[!] prebuilt libprivwa_redirect.so reg pubkey sentinel mismatch")
        data = data.replace(REG_PUB_SENTINEL, reg_pub_bytes)
    return data

def build_clean_nsc():
    pre = PREBUILT_DIR / "nsc_clean.xml"
    if pre.exists():
        return pre.read_bytes()
    proj = Path(tempfile.mkdtemp(prefix="nsc_"))
    (proj / "res" / "xml").mkdir(parents=True)
    (proj / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.privwa.nsc">'
        '<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/></manifest>'
    )
    (proj / "res" / "xml" / "nsc.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<network-security-config>'
        '<base-config cleartextTrafficPermitted="true">'
        '<trust-anchors><certificates src="system"/></trust-anchors>'
        '</base-config>'
        '</network-security-config>'
    )
    flat = proj / "compiled.zip"
    env = dict(os.environ, JAVA_HOME=JAVA_HOME)
    run([AAPT2, "compile", "--dir", proj / "res", "-o", flat], env=env)
    nsc_apk = proj / "nsc.apk"
    run([AAPT2, "link", "-o", nsc_apk, "-I", AJAR, "-R", flat, "--manifest", proj / "AndroidManifest.xml"], env=env)
    with zipfile.ZipFile(nsc_apk) as z:
        return z.read("res/xml/nsc.xml")


def fix_dex_checksums(buf):
    data = bytearray(buf)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]) & 0xFFFFFFFF)
    return bytes(data)


def patch_dex(data, old_b, new_b, label):
    n = data.count(old_b)
    if n < 1:
        if new_b in data:
            print(f"  {label} already patched — skipping")
            return data
        raise SystemExit(f"[!] {label} key not found in DEX")
    print(f"  patched {label} in {n} DEX location(s)")
    return fix_dex_checksums(data.replace(old_b, new_b))


def rewrite_zip(src, dst, overrides=None, extra=None, drop_names=None):
    overrides = overrides or {}
    drop_names = drop_names or set()
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", allowZip64=True) as zout:
        for info in zin.infolist():
            name = info.filename
            if name in drop_names:
                continue
            if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
                continue
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            data = overrides.get(name, None)
            if data is None:
                data = zin.read(name)
            zout.writestr(zi, data)
        if extra:
            for name, data in extra.items():
                zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, data)


def sign_apk(unsigned, signed):
    unsigned = Path(unsigned)
    signed = Path(signed)
    aligned = unsigned.with_suffix(".aligned.apk")
    run([ZIPALIGN, "-f", "-p", "4", unsigned, aligned])
    run([APKSIGNER, "sign", "--ks", KS_PATH, "--ks-pass", f"pass:{KS_PASS}",
         "--key-pass", f"pass:{KS_PASS}", "--v1-signing-enabled", "true",
         "--v2-signing-enabled", "true", "--in", aligned, "--out", signed], env={**os.environ, "JAVA_HOME": JAVA_HOME})
    aligned.unlink(missing_ok=True)


def pull_stock():
    STOCK_DIR.mkdir(parents=True, exist_ok=True)
    paths = [l.strip().replace("package:", "") for l in adb("shell", "pm", "path", "com.whatsapp").splitlines() if l.strip()]
    pulled = []
    for p in paths:
        local = STOCK_DIR / Path(p).name
        if not local.exists():
            run([ADB, "-s", SERIAL, "pull", p, local])
        pulled.append(local)
    return pulled


def pull_decompressed_spo():
    out = BUILD_DIR / "libs_spo"
    if (out / "libwhatsapp.so").exists():
        return out
    out.parent.mkdir(parents=True, exist_ok=True)
    tar_path = BUILD_DIR / "libs_spo.tar"
    run(["sh", "-c", f"{ADB} -s {SERIAL} exec-out \"su -c 'tar -C /data/data/com.whatsapp/files/decompressed -cf - libs.spo'\" > {tar_path}"])
    extract_dir = BUILD_DIR / "spo_extract"
    shutil.rmtree(extract_dir, ignore_errors=True)
    extract_dir.mkdir(parents=True)
    run(["tar", "-xf", tar_path, "-C", extract_dir])
    shutil.move(extract_dir / "libs.spo", out)
    return out


def patch_x6g_trust_manager(dec):
    """Trust system CAs (incl. PrivWa ECDSA root) for WATLS media SSL (X.X6G).

    WATLS media uploads go through X.XD1 -> custom TrustManager X.X6G whose
    getAcceptedIssuers() returns hardcoded WhatsApp root CAs (XD5/UZf), so media
    uploads fail with Path does not chain with any of the trust anchors even when
    the PrivWa root is installed in system + Conscrypt stores. Delegate to the
    default system TrustManager first and fall back to original X6G verification.
    """
    hits = list(Path(dec).glob("smali*/X/X6G.smali"))
    if not hits:
        print("  [warn] X/X6G.smali not found — skipping X6G trust patch")
        return
    p = hits[0]
    s = p.read_text()
    if "checkServerTrustedPrivwaOrig" in s:
        return
    m = re.search(
        r"\.method public checkServerTrusted\(\[Ljava/security/cert/X509Certificate;Ljava/lang/String;\)V\n.*?\.end method",
        s, re.S,
    )
    if not m:
        print("  [warn] X6G.checkServerTrusted signature not found — skipping")
        return
    orig = m.group(0)
    orig_renamed = orig.replace(
        ".method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V",
        ".method private checkServerTrustedPrivwaOrig([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V",
        1,
    )
    wrapper = """
.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 3

    :try_start_0
    invoke-static {}, Ljavax/net/ssl/TrustManagerFactory;->getDefaultAlgorithm()Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Ljavax/net/ssl/TrustManagerFactory;->getInstance(Ljava/lang/String;)Ljavax/net/ssl/TrustManagerFactory;

    move-result-object v0

    const/4 v1, 0x0

    invoke-virtual {v0, v1}, Ljavax/net/ssl/TrustManagerFactory;->init(Ljava/security/KeyStore;)V

    invoke-virtual {v0}, Ljavax/net/ssl/TrustManagerFactory;->getTrustManagers()[Ljavax/net/ssl/TrustManager;

    move-result-object v0

    const/4 v1, 0x0

    aget-object v0, v0, v1

    check-cast v0, Ljavax/net/ssl/X509TrustManager;

    invoke-interface {v0, p1, p2}, Ljavax/net/ssl/X509TrustManager;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0

    return-void

    :catch_0
    move-exception v0

    invoke-direct {p0, p1, p2}, LX/X6G;->checkServerTrustedPrivwaOrig([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V

    return-void
.end method
"""
    p.write_text(s[:m.start()] + orig_renamed + "\n" + wrapper + s[m.end():])
    print(f"      patched X6G trust manager ({p.relative_to(dec)}) to trust system CAs")


def build_all(stock_files=None, build_root=None):
    global BUILD_DIR
    if build_root is not None:
        BUILD_DIR = Path(build_root)
    print("[1/8] Fetching live server keys and WAN endpoint…")
    new_root_hex, new_reg_hex, wan_pub, wan_ip, wan_port = fetch_server_config()
    new_root = bytes.fromhex(new_root_hex)
    new_reg = bytes.fromhex(new_reg_hex)
    print(f"      WAN endpoint: {wan_pub} ({wan_ip}:{wan_port})")

    if stock_files is None:
        stock_files = pull_stock()
    stock_files = [Path(p) for p in stock_files]
    base_apk = next((p for p in stock_files if p.name == "base.apk"), None)
    if base_apk is None:
        raise SystemExit("[!] base.apk missing from input APKs")
    ensure_keystore()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="pw_apktool_"))
    dec = work / "dec"
    print("[2/8] Decoding base.apk smali…")
    run([APKTOOL, "d", "-f", "-r", base_apk, "-o", dec])

    print("[3/8] Injecting overlay smali hook + compiling overlay dex…")
    smali_005 = dec / "smali" / "X" / "005.smali"
    s = smali_005.read_text()
    needle = "    invoke-super {p0}, LX/002;->onCreate()V\n"
    assert needle in s, "onCreate super call not found in X/005.smali"
    inject = (
        needle
        + f'    const-string v0, "{wan_pub}"\n'
        + "    invoke-static {p0, v0}, Lcom/privwa/Overlay;->init(Landroid/app/Application;Ljava/lang/String;)V\n"
    )
    s = s.replace(needle, inject, 1)
    smali_005.write_text(s)
    # Disable Java CertificateVerifier pin exceptions (verify* methods return void)
    cv_hits = list(dec.glob("smali*/com/facebook/mobilenetwork/internal/certificateverifier/CertificateVerifier.smali"))
    if cv_hits:
        import re as _re
        cvp = cv_hits[0]
        cv_txt = cvp.read_text()
        def _noop(m):
            lines = (m.group(1) + m.group(2) + m.group(3)).splitlines()
            ln = 0
            for l in lines:
                ls = l.strip()
                if ls.startswith(".locals ") or ls.startswith(".registers "):
                    ln = int(ls.split()[1], 0)
                    break
            return f"{lines[0]}\n    .locals {ln}\n\n    return-void\n{lines[-1]}"
        cv_new, cnt = _re.subn(r"(\.method [^\n]*\b(?:verify|verifyWithProofOfPossession)\([^\n]*\n)(.*?)(\.end method)", _noop, cv_txt, flags=_re.S)
        cvp.write_text(cv_new)
        print(f"      disabled {cnt} Java CertificateVerifier pin methods")

    patch_x6g_trust_manager(dec)

    overlay_dex = build_overlay_dex()
    nsc_path = find_nsc_path(base_apk)
    nsc_bin = build_clean_nsc()

    print("[4/8] Rebuilding base.apk…")
    rebuilt = work / "base.rebuilt.apk"
    run([APKTOOL, "b", dec, "-o", rebuilt])

    print("[5/8] Patching DEX keys, NSC pins and adding classes17.dex…")
    with zipfile.ZipFile(rebuilt) as z:
        c2 = patch_dex(z.read("classes2.dex"), OLD_NOISE_ROOT, new_root, "Noise root (classes2)")
        c12 = patch_dex(z.read("classes12.dex"), OLD_REG_PUB, new_reg, "Reg pubkey (classes12)")
    patched_base = work / "base.patched.apk"
    rewrite_zip(
        rebuilt, patched_base,
        overrides={"classes2.dex": c2, "classes12.dex": c12, nsc_path: nsc_bin},
        extra={"classes17.dex": overlay_dex.read_bytes(), "assets/privwa/libprivwa_redirect.so": build_native_redirect(wan_ip, wan_port, new_reg)},
    )
    sign_apk(patched_base, BUILD_DIR / "signed_base.apk")

    print("[6/8] Keeping original arm64 native split (re-signed with PrivWa key)…")
    arm_orig = next((p for p in stock_files if p.name == "split_config.arm64_v8a.apk"), None)
    arm_signed = None
    if arm_orig is not None:
        arm_signed = BUILD_DIR / "signed_arm64.apk"
        sign_apk(arm_orig, arm_signed)

    print("[7/8] Signing remaining original splits with PrivWa key…")
    other_signed = []
    other_dir = BUILD_DIR / "other_splits"
    other_dir.mkdir(exist_ok=True)
    for p in stock_files:
        if p.name in ("base.apk", "split_config.arm64_v8a.apk"):
            continue
        out = other_dir / p.name
        run([APKSIGNER, "sign", "--ks", KS_PATH, "--ks-pass", f"pass:{KS_PASS}",
             "--key-pass", f"pass:{KS_PASS}", "--in", p, "--out", out],
            env={**os.environ, "JAVA_HOME": JAVA_HOME})
        other_signed.append(out)

    print("[8/8] Build complete:")
    print("      base :", BUILD_DIR / "signed_base.apk")
    return {
        "base": BUILD_DIR / "signed_base.apk",
        "arm64": arm_signed,
        "others": other_signed,
        "wan_pub": wan_pub, "wan_ip": wan_ip, "wan_port": wan_port,
        "stock": stock_files,
    }


def restore_stock(stock_files=None):
    if not stock_files:
        stock_files = sorted(STOCK_DIR.glob("*.apk"))
        if (STOCK_DIR / "base.apk").exists() and (STOCK_DIR / "split_config.arm64_v8a.apk") in stock_files:
            stock_files = [STOCK_DIR / "base.apk", STOCK_DIR / "split_config.arm64_v8a.apk"] + [
                p for p in stock_files if p.name not in ("base.apk", "split_config.arm64_v8a.apk")
            ]
    print("[!] Uninstalling patched WhatsApp…")
    adb_su("pm uninstall com.whatsapp || true")
    cmd = [ADB, "-s", SERIAL, "install-multiple", "--no-incremental", *[str(p) for p in stock_files]]
    run(cmd)
    adb_su("iptables -t nat -F PRIVWA 2>/dev/null")
    adb_su("iptables -t nat -D OUTPUT -j PRIVWA 2>/dev/null")


def push_native_reg_patch(wan_reg_bytes):
    """Patch OLD_REG_PUB -> PrivWa reg key inside SoLoader decompressed libs.spo on device."""
    spo_dir = "/data/data/com.whatsapp/files/decompressed/libs.spo"
    for lib in ("libwhatsapp.so", "libwasafe.so"):
        tmp_local = Path(tempfile.mkdtemp(prefix="pw_lib_")) / lib
        out = subprocess.run([ADB, "-s", SERIAL, "shell", "su", "-c", f"cat {spo_dir}/{lib}"], capture_output=True)
        data = out.stdout
        if not data:
            print(f"  [warn] {lib} not found in libs.spo (skipping)")
            continue
        hits = data.count(OLD_REG_PUB)
        if hits == 0:
            print(f"  {lib}: reg pubkey already patched or not present")
            continue
        tmp_local.write_bytes(data.replace(OLD_REG_PUB, wan_reg_bytes))
        run([ADB, "-s", SERIAL, "push", tmp_local, f"/data/local/tmp/pw_{lib}"])
        adb_su(
            f"cat /data/local/tmp/pw_{lib} > {spo_dir}/{lib} && "
            f"U=$(stat -c %u /data/data/com.whatsapp) && chown $U:$U {spo_dir}/{lib} && "
            f"chmod 755 {spo_dir}/{lib} && restorecon {spo_dir}/{lib} 2>/dev/null; echo OK"
        )
        print(f"  patched {lib} in libs.spo ({hits} hit)")


def clear_stale_iptables():
    """Remove any legacy PRIVWA DNAT rules/chains — device runs with no DNAT rules."""
    adb_su(
        "iptables -t nat -D OUTPUT -j PRIVWA 2>/dev/null; "
        "iptables -t nat -F PRIVWA 2>/dev/null; "
        "iptables -t nat -X PRIVWA 2>/dev/null; "
        "ip6tables -F OUTPUT 2>/dev/null; echo IPTABLES_CLEAN"
    )


def install_and_setup(b):
    print("[install] Uninstalling existing WhatsApp (stock splits backed up in ./stock)…")
    adb_su("pm uninstall com.whatsapp || true")

    print("[install] Installing patched base + arm64 + all splits (--no-incremental)…")
    all_apks = [b["base"]] + ([b["arm64"]] if b.get("arm64") else []) + b["others"]
    run([ADB, "-s", SERIAL, "install-multiple", "--no-incremental", *[str(p) for p in all_apks]])

    clear_stale_iptables()

    # Proper root CA (CA:TRUE) so pin-free NSC + trust-all trust server HTTPS chain
    server_cert = Path(os.environ.get("WA_ROOT_CA_CERT") or ("/tmp/pw_ca_ec/root.crt" if Path("/tmp/pw_ca_ec/root.crt").exists() else "/tmp/pw_ca/root.crt"))
    if not server_cert.exists():
        raise SystemExit(f"[!] Root CA cert not found at {server_cert} — set WA_ROOT_CA_CERT")
    h = run(["openssl", "x509", "-in", server_cert, "-noout", "-subject_hash_old"], capture=True).stdout.strip()
    cert_name = h.splitlines()[0].strip() + ".0"
    run([ADB, "-s", SERIAL, "push", server_cert, "/data/local/tmp/pw_ca.crt"])
    for store in ("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"):
        adb_su(
            f"cp /data/local/tmp/pw_ca.crt {store}/{cert_name}; chmod 644 {store}/{cert_name}; "
            f"chcon --reference=$(ls {store}/*.0 | head -n 1) {store}/{cert_name} 2>/dev/null; true"
        )
    print(f"  trusted root CA installed as {cert_name}")

    # First launch decompresses libs.spo via SoLoader; force-stop before patching native libs.
    adb_su("am start -n com.whatsapp/.Main")
    import time as _t
    _t.sleep(7)
    adb_su("am force-stop com.whatsapp")

    _new_reg = bytes.fromhex(fetch_server_config()[1])
    push_native_reg_patch(_new_reg)
    apply_native_tls_patch()  # patches libwhatsappmerged.so and starts WhatsApp again

    # Pre-seed overlay prefs (never root-mkdir shared_prefs; only touch existing dir)
    prefs_xml = (
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<map>\n"
        f'    <string name="endpoint">{b["wan_pub"]}</string>\n'
        "</map>\n"
    )
    import base64 as _b64
    pb64 = _b64.b64encode(prefs_xml.encode()).decode()
    adb_su(
        f"U=$(stat -c %u /data/data/com.whatsapp) && "
        "if [ -d /data/data/com.whatsapp/shared_prefs ]; then "
        f"chown $U:$U /data/data/com.whatsapp/shared_prefs; "
        f"echo {pb64} | base64 -d > /data/data/com.whatsapp/shared_prefs/privwa_overlay_prefs.xml; "
        "chown $U:$U /data/data/com.whatsapp/shared_prefs/privwa_overlay_prefs.xml; "
        "chmod 660 /data/data/com.whatsapp/shared_prefs/privwa_overlay_prefs.xml; fi"
    )

    # Seed 0-byte msgstore.db only if absent (prevents 2.27 NO_FILE_UNEXPECTED early passive open crash)
    adb_su(
        "if [ ! -e /data/data/com.whatsapp/databases/msgstore.db ]; then "
        "U=$(stat -c %u /data/data/com.whatsapp); "
        "touch /data/data/com.whatsapp/databases/msgstore.db && "
        "chown $U:$U /data/data/com.whatsapp/databases/msgstore.db && "
        "chmod 660 /data/data/com.whatsapp/databases/msgstore.db && "
        "restorecon /data/data/com.whatsapp/databases/msgstore.db 2>/dev/null; fi"
    )

    adb_su("am force-stop com.whatsapp; am start -n com.whatsapp/.Main")
    print(f"\n[OK] Patched WhatsApp installed with in-APK native redirect (no iptables/proxies/Frida).")
    print(f"     WAN endpoint preloaded: {b['wan_pub']}")
    print("     Tap pink 'PrivWa' bubble to Fetch URL / swap server if Pinggy cycles.")




def apply_native_tls_patch():
    """Patch libwhatsappmerged.so inside SoLoader's decompressed libs.spo on device."""
    print("[native] Applying native TLS verify bypass to decompressed libwhatsappmerged.so…")
    pull_path = BUILD_DIR / "device_libwhatsappmerged.so"
    tmp_remote = "/data/local/tmp/pw_libmerged_orig.so"
    spo = "/data/data/com.whatsapp/files/decompressed/libs.spo/libwhatsappmerged.so"
    adb_su(f"cp {spo} {tmp_remote} && chmod 644 {tmp_remote}")
    run([ADB, "-s", SERIAL, "pull", tmp_remote, pull_path], capture=True)
    data = bytearray(pull_path.read_bytes())
    # Verify original prologue expected before patching (bti c or paciasp)
    data[0x53b9bc:0x53b9bc+12] = bytes.fromhex("5f2403d51f280039c0035fd6")  # authmode = VERIFY_NONE
    data[0x53b9c8:0x53b9c8+12] = bytes.fromhex("5f2403d51f3400f9c0035fd6")  # custom verify cb = NULL
    # Keep fizzy_client_set_certificate_chain_verify_cb intact (NOPing it leaves
    # Fizz on an empty default verifier). ClientBoundVerifier.virtual_16 branches
    # straight to its clean success block (0x543d00, w0=1) — 0x543ccc is the FAILURE
    # return (w0=0 with empty error string -> "verifier failure: ").
    data[0x544f40:0x544f40+12] = bytes.fromhex("5f2403d501a004f9c0035fd6")  # original setter
    data[0x55ee58:0x55ee58+16] = bytes.fromhex("450000b4bf0000b900008052c0035fd6")
    br = (0x14000000 | (((0x543d00 - 0x543c54) >> 2) & 0x03ffffff)).to_bytes(4, "little")
    data[0x543c54:0x543c54+4] = br
    out = BUILD_DIR / "libwhatsappmerged_patched.so"
    out.write_bytes(data)
    run([ADB, "-s", SERIAL, "push", out, "/data/local/tmp/pw_libmerged_new.so"])
    adb_su(f"cat /data/local/tmp/pw_libmerged_new.so > {spo}")
    adb_su("am force-stop com.whatsapp")
    adb_su("am start -n com.whatsapp/.Main")
    print("      native TLS lib patched and WhatsApp restarted")


def build_upload(input_dir, out_dir, api=None):
    """Build patched, signed APKs from uploaded stock APKs into a zip bundle.

    input_dir holds base.apk plus any split APKs uploaded by the user. Output
    out_dir gets privwa_patched_apks.zip (all signed APKs + install notes) and a
    top-level signed base.apk copy for single-file downloads.
    """
    global API
    if api:
        API = api.rstrip("/")
    input_dir, out_dir = Path(input_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    apks = sorted(input_dir.glob("*.apk"))
    if not apks:
        raise SystemExit(f"[!] no .apk files found in {input_dir}")
    base_src = next((p for p in apks if p.name == "base.apk"), max(apks, key=lambda x: x.stat().st_size))

    # Stage into a clean directory with canonical base.apk name.
    stage = out_dir / "input_staged"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True, exist_ok=True)
    staged = []
    for src in apks:
        name = "base.apk" if src == base_src else src.name
        dst = stage / name
        if src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        staged.append(dst)

    work = out_dir / "build_work"
    b = build_all(stock_files=staged, build_root=work)
    signed_all = [b["base"]] + ([b["arm64"]] if b.get("arm64") else []) + b["others"]

    apk_out_dir = out_dir / "apks"
    shutil.rmtree(apk_out_dir, ignore_errors=True)
    apk_out_dir.mkdir(parents=True, exist_ok=True)
    final_apks = []
    for f in signed_all:
        dst = apk_out_dir / Path(f).name
        shutil.copy2(f, dst)
        final_apks.append(dst)

    # Also copy base.apk (signed patched base) to top of out_dir for single download
    shutil.copy2(b["base"], out_dir / "privwa_patched_base.apk")

    zip_path = out_dir / "privwa_patched_apks.zip"
    wan_pub = fetch_server_config()[2]
    install_note = (
        f"PrivWa patched WhatsApp build for endpoint {wan_pub}\n\n"
        "Install all APKs in one command (from this folder):\n"
        "  adb install-multiple --no-incremental *.apk\n\n"
        "Or push individual APK files with: adb install-multiple base.apk split_*.apk\n"
    )
    with zipfile.ZipFile(zip_path, "w", allowZip64=True) as z:
        for f in final_apks:
            z.write(f, arcname=f.name)
        z.writestr("install-adb.txt", install_note)
    print("UPLOAD_BUILD_DONE zip=" + str(zip_path))
    return zip_path


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode == "upload":
        args = sys.argv[2:]
        def opt(flag, default=None):
            if flag in args:
                return args[args.index(flag) + 1]
            return default
        in_dir = opt("--input")
        out_dir = opt("--out")
        api = opt("--api")
        if not in_dir or not out_dir:
            raise SystemExit("usage: patch_apk.py upload --input DIR --out DIR [--api URL]")
        build_upload(in_dir, out_dir, api=api)
        return
    if mode == "install":
        args = sys.argv[2:]
        def opt2(flag, default=None):
            if flag in args:
                return args[args.index(flag) + 1]
            return default
        src_dir = Path(opt2("--dir"))
        api = opt2("--api")
        if not src_dir or not src_dir.is_dir():
            raise SystemExit("usage: patch_apk.py install --dir DIR [--api URL]")
        if api:
            global API
            API = api.rstrip("/")
        apk_files = sorted(src_dir.glob("*.apk"))
        if not apk_files and (src_dir / "privwa_patched_apks.zip").exists():
            unpack = src_dir / "unpacked"
            with zipfile.ZipFile(src_dir / "privwa_patched_apks.zip") as z:
                z.extractall(unpack)
            apk_files = sorted(unpack.glob("*.apk"))
        base = next((x for x in apk_files if x.name in ("signed_base.apk", "privwa_patched_base.apk")), None)
        if base is None:
            raise SystemExit("[!] patched base APK not found in " + str(src_dir))
        arm = next((x for x in apk_files if x.name == "signed_arm64.apk"), None)
        others = [x for x in apk_files if x != base and x != arm]
        _, _, wan_pub, wan_ip, wan_port = fetch_server_config()
        b = {"base": base, "arm64": arm, "others": others, "wan_pub": wan_pub, "wan_ip": wan_ip, "wan_port": wan_port}
        install_and_setup(b)
        return
    if mode == "restore-stock":
        restore_stock()
        return
    b = build_all()
    if mode == "build":
        return
    install_and_setup(b)


if __name__ == "__main__":
    main()
