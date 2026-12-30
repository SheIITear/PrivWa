/*
 * WhatsApp Web -> private wa_server connector (direct or via tunnel).
 *
 * Paste this whole file into the DevTools console of https://web.whatsapp.com
 * (with the priv server running).
 *
 * Endpoint selection:
 *   - By default the connector asks the priv server for its published tunnel
 *     endpoint (GET /api/noise -> public_host) and runs everything through it
 *     (shim popup, /ws/chat socket, media HTTP). If the server publishes no
 *     tunnel, it talks to the priv server directly.
 *   - Override without editing this file (set before pasting):
 *       window.__waPrivConfig = { tunnel: 'http://host:port' };       // explicit tunnel origin
 *       window.__waPrivConfig = { privServer: 'http://1.2.3.4:4000' }; // direct server origin
 *       window.__waPrivConfig = { direct: true };                     // skip tunnel, use privServer
 *
 * What it does:
 *   1. Opens a small helper popup served by the server (GET /__waweb_shim) on
 *      the server/tunnel origin.  WA Web's own CSP (connect-src) forbids the
 *      page from opening a WebSocket to 127.0.0.1 or the tunnel, and that CSP
 *      is inherited by iframes / blob documents, but a top-level popup
 *      navigation is not restricted - the popup has no CSP and can reach the
 *      server.
 *   2. Replaces window.WebSocket with a shim that tunnels the WA protocol
 *      WebSocket (wss://web.whatsapp.com/ws/chat) through that popup with
 *      postMessage.
 *   3. Patches WA Web's Noise certificate check (WAVerifyChainCertificateWA6)
 *      to trust the private server's Noise CA root (fetched from /api/noise)
 *      instead of WhatsApp's production root key.
 *   4. Strips edge-routing (ED) from stored noise info so the Noise prologue
 *      stays the plain "WA\x06\x03" the server expects.
 *   5. Proxies media fetch/XHR for the server's advertised media host through
 *      the popup (same origin as the server/tunnel).
 *   6. Closes the current production socket and forces the comms socket loop
 *      to reconnect, which now goes through the shim to the private server.
 *
 * Undo: window.__waPrivShim.restore()
 */
(async () => {
  'use strict';

  // ── config (override via window.__waPrivConfig before pasting) ──────────
  const CFG = Object.assign(
    {
      privServer: 'http://127.0.0.1:4000', // direct priv server origin (used to discover the tunnel)
      tunnel: '',                          // explicit tunnel origin, e.g. 'http://abc.run.pinggy-free.link:41115'
      direct: false,                       // true = ignore tunnel, always use privServer
    },
    window.__waPrivConfig || {}
  );
  const trimOrigin = (s) => String(s || '').trim().replace(/\/+$/, '');
  const toOrigin = (s) => {
    const v = trimOrigin(s);
    if (!v) return '';
    return /^https?:\/\//i.test(v) ? v : 'http://' + v;
  };
  const PRIV_SERVER = trimOrigin(CFG.privServer);
  const TUNNEL = CFG.direct ? '' : trimOrigin(CFG.tunnel);
  const tag = '%c[wa-shim]';
  const css = 'color:#25d366;font-weight:bold';
  const log = (...a) => console.log(tag, css, ...a);
  const warn = (...a) => console.warn(tag, css, ...a);

  if (typeof require !== 'function' || typeof __d !== 'function') {
    throw new Error('[wa-shim] run this in the web.whatsapp.com page console');
  }

  // ── 0. tear down a previous run, if any ────────────────────────────────
  if (window.__waPrivShim && typeof window.__waPrivShim.restore === 'function') {
    try { window.__waPrivShim.restore(); } catch (e) { warn('restore failed', e); }
  }

  // ── 1. open the helper popup + discover the endpoint ───────────────────
  let shimOrigin = TUNNEL || PRIV_SERVER;
  const popup = window.open(
    shimOrigin + '/__waweb_shim',
    'wa_private_shim_' + Date.now(),
    'popup=1,width=420,height=260'
  );
  if (!popup) {
    throw new Error('[wa-shim] popup blocked - allow popups for web.whatsapp.com and paste again');
  }

  // Ask the shim popup for /api/noise (CA root + published tunnel endpoint).
  // The hello is re-posted on a timer because the popup may still be loading
  // or navigating to another origin.
  const askHello = (timeoutMs, what) => new Promise((resolve, reject) => {
    let iv = null;
    const timer = setTimeout(() => {
      clearInterval(iv);
      window.removeEventListener('message', onMsg);
      reject(new Error('[wa-shim] timeout waiting for shim popup hello (' + what + ') - is the priv server reachable at ' + shimOrigin + '?'));
    }, timeoutMs);
    function onMsg(ev) {
      const m = ev.data;
      if (ev.source !== popup || !m || m.__washim !== 1 || m.type !== 'hello') return;
      clearTimeout(timer);
      clearInterval(iv);
      window.removeEventListener('message', onMsg);
      resolve(m);
    }
    window.addEventListener('message', onMsg);
    const ping = () => { try { popup.postMessage({ __washim: 1, type: 'hello' }, '*'); } catch (e) {} };
    ping();
    iv = setInterval(ping, 400);
  });

  let hello = await askHello(10000, 'direct ' + shimOrigin);
  if (hello.error) throw new Error('[wa-shim] shim hello failed: ' + hello.error);

  // Default mode: use the tunnel endpoint published by the priv server
  // (WA.Transport.Tunnel -> public_host in /api/noise). Move the popup to the
  // tunnel origin so the chat socket and media requests are same-origin there.
  if (!TUNNEL && hello.public_host) {
    const tunnelOrigin = toOrigin(hello.public_host);
    if (tunnelOrigin && tunnelOrigin !== shimOrigin) {
      log('priv server publishes tunnel ' + tunnelOrigin + ' - switching shim popup to it');
      const directOrigin = shimOrigin;
      shimOrigin = tunnelOrigin;
      popup.location.href = tunnelOrigin + '/__waweb_shim';
      try {
        hello = await askHello(15000, 'tunnel ' + tunnelOrigin);
        if (hello.error) throw new Error(hello.error);
      } catch (e) {
        // Tunnel stale/unreachable: fall back to the direct priv server.
        warn('tunnel handshake failed (' + e.message + ') - falling back to direct ' + directOrigin);
        shimOrigin = directOrigin;
        popup.location.href = directOrigin + '/__waweb_shim';
        hello = await askHello(10000, 'direct ' + directOrigin);
        if (hello.error) throw new Error('[wa-shim] shim hello failed: ' + hello.error);
      }
    }
  }

  const ORIGIN = shimOrigin;
  const WS_TARGET = ORIGIN.replace(/^http/i, 'ws') + '/ws/chat';
  const MEDIA_ORIGIN = ORIGIN;
  const CA_ROOT_HEX = String(hello.ca_root_public || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(CA_ROOT_HEX)) throw new Error('[wa-shim] bad ca_root_public: ' + hello.ca_root_public);
  log('shim popup ready on ' + ORIGIN + ' (' + (ORIGIN === PRIV_SERVER ? 'direct' : 'tunnel') + '); Noise CA root ' + CA_ROOT_HEX.slice(0, 16) + '...');

  // ── 2. WebSocket shim (tunnel through the popup) ───────────────────────
  const NativeWebSocket = window.WebSocket;
  const socks = new Map();
  let nextSockId = 1;

  function isWaChatUrl(u) {
    return /(^|\.)web\.whatsapp\.com/i.test(u.hostname) && /\/ws\/chat/.test(u.pathname);
  }

  class PrivateServerWebSocket {
    constructor(url, protocols) {
      let u;
      try { u = new URL(String(url), location.href); } catch (e) { u = null; }
      if (!u || !isWaChatUrl(u)) {
        // not the chat socket - leave it to the browser
        return new NativeWebSocket(url, protocols);
      }
      this.url = WS_TARGET + (u.search || '');
      this.protocol = '';
      this.extensions = '';
      this.bufferedAmount = 0;
      this.binaryType = 'arraybuffer';
      this.readyState = 0; // CONNECTING
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._listeners = Object.create(null);
      this._id = nextSockId++;
      socks.set(this._id, this);
      log('opening tunneled socket #' + this._id, this.url, '(was ' + u.href + ')');
      popup.postMessage({ __washim: 1, type: 'open', id: this._id, url: this.url }, '*');
    }
    addEventListener(type, fn) {
      (this._listeners[type] || (this._listeners[type] = [])).push(fn);
    }
    removeEventListener(type, fn) {
      const a = this._listeners[type];
      if (!a) return;
      const i = a.indexOf(fn);
      if (i >= 0) a.splice(i, 1);
    }
    _fire(type, ev) {
      const h = this['on' + type];
      if (typeof h === 'function') {
        try { h.call(this, ev); } catch (e) { console.error(tag, css, e); }
      }
      const a = this._listeners[type];
      if (a) for (const fn of a.slice()) {
        try { fn.call(this, ev); } catch (e) { console.error(tag, css, e); }
      }
    }
    _onShim(m) {
      if (m.type === 'open') {
        this.readyState = 1;
        log('tunneled socket #' + this._id + ' open');
        this._fire('open', new Event('open'));
      } else if (m.type === 'message') {
        this._fire('message', new MessageEvent('message', { data: m.data }));
      } else if (m.type === 'error') {
        this._fire('error', new Event('error'));
      } else if (m.type === 'close') {
        this.readyState = 3;
        socks.delete(this._id);
        log('tunneled socket #' + this._id + ' closed', m.code, m.reason || '');
        this._fire('close', new CloseEvent('close', {
          code: m.code == null ? 1006 : m.code,
          reason: m.reason || '',
          wasClean: !!m.wasClean,
        }));
      }
    }
    send(data) {
      if (this.readyState !== 1) throw new DOMException('WebSocket is not open', 'InvalidStateError');
      let payload = data;
      if (ArrayBuffer.isView(data)) {
        payload = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
      } else if (data instanceof ArrayBuffer) {
        payload = data;
      } else {
        payload = new TextEncoder().encode(String(data)).buffer;
      }
      popup.postMessage({ __washim: 1, type: 'send', id: this._id, data: payload }, '*');
    }
    close(code, reason) {
      if (this.readyState === 2 || this.readyState === 3) return;
      this.readyState = 2;
      popup.postMessage({ __washim: 1, type: 'close', id: this._id, code: code || 1000, reason: reason || '' }, '*');
    }
  }
  PrivateServerWebSocket.CONNECTING = 0;
  PrivateServerWebSocket.OPEN = 1;
  PrivateServerWebSocket.CLOSING = 2;
  PrivateServerWebSocket.CLOSED = 3;

  // ── 2b. HTTP proxy for local media host (blocked by WA Web's CSP) ──────
  // WA Web's CSP `connect-src` only allows https://*.whatsapp.net etc., so
  // direct requests to the media host are refused before leaving the page.
  // WA Web downloads/upload media through its XHR-based sharedFetch
  // (responseType arraybuffer / text), so we shim both XMLHttpRequest and
  // fetch for media-host URLs and tunnel them through the CSP-free shim popup
  // (same origin as the server/tunnel, ORIGIN). The server advertises
  // 127.0.0.1 for web companions; the tunnel hostname is also intercepted so
  // tunnel-advertised media URLs work too.
  const NativeFetch = window.fetch;
  const NativeXHR = window.XMLHttpRequest;
  const httpReqs = new Map();
  let nextHttpId = 1;
  const mediaHosts = new Set(['127.0.0.1', 'localhost']);
  try { mediaHosts.add(new URL(MEDIA_ORIGIN).hostname); } catch (e) {}
  // Primary advertises mmg.whatsapp.net in media_conn (Android Mms4RouteSupplier
  // requires a .whatsapp.net hostname); history-sync and message media blobs are
  // uploaded under https://mmg.whatsapp.net/mms/... and must be served by PrivWa
  // rather than fetched from real Meta production.
  const isLocalMediaUrl = (u) => {
    if (!u) return false;
    if (mediaHosts.has(u.hostname)) return true;
    return (u.hostname === 'mmg.whatsapp.net' || u.hostname.endsWith('.whatsapp.net')) && (u.pathname || '').startsWith('/mms/');
  };
  const mediaTarget = (u) => MEDIA_ORIGIN + (u.pathname || '') + (u.search || '');

  window.fetch = async function (input, init) {
    let u = null;
    try {
      const raw = (typeof input === 'string' || input instanceof URL) ? String(input) : (input && input.url) || '';
      u = new URL(raw, location.href);
    } catch (e) { u = null; }
    if (!isLocalMediaUrl(u)) return NativeFetch.apply(this, arguments);
    const method = (init && init.method) || (input && input.method) || 'GET';
    const headers = {};
    try {
      const h = (init && init.headers) || (input && input.headers);
      if (h) {
        if (typeof Headers !== 'undefined' && h instanceof Headers) h.forEach((v, k) => { headers[k] = v; });
        else if (Array.isArray(h)) h.forEach(([k, v]) => { headers[k] = v; });
        else Object.assign(headers, h);
      }
    } catch (e) {}
    let body = init && init.body;
    if (body == null && input && typeof input !== 'string' && input.body && method !== 'GET' && method !== 'HEAD') {
      try { body = await input.clone().arrayBuffer(); } catch (e) {}
    }
    if (ArrayBuffer.isView(body)) body = body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
    const target = mediaTarget(u);
    const id = nextHttpId++;
    return new Promise((resolve, reject) => {
      httpReqs.set(id, {
        resolve: (m) => {
          try {
            resolve(new Response(m.body, { status: m.status, statusText: m.statusText || '', headers: m.headers || [] }));
          } catch (e) { reject(new TypeError('wa-shim http response: ' + e)); }
        },
        reject: (err) => reject(new TypeError('wa-shim http proxy error: ' + err)),
      });
      const sig = init && init.signal;
      if (sig) {
        if (sig.aborted) { httpReqs.delete(id); reject(new DOMException('Aborted', 'AbortError')); return; }
        sig.addEventListener('abort', () => { if (httpReqs.delete(id)) reject(new DOMException('Aborted', 'AbortError')); });
      }
      popup.postMessage({ __washim: 1, type: 'http', id, url: target, method, headers, body: body === undefined ? null : body }, '*');
    });
  };

  function ShimXHR() {
    this._native = null;
    this._local = false;
    this._aborted = false;
    this._reqHeaders = {};
    this._respHeaders = [];
    this._rawUrl = '';
    this._method = 'GET';
    this.readyState = 0;
    this.status = 0;
    this.statusText = '';
    this.response = null;
    this.responseText = '';
    this.responseType = '';
    this.responseURL = '';
    this.timeout = 0;
    this.withCredentials = false;
    this.upload = {};
    this.onreadystatechange = null;
    this.onerror = null;
    this.ontimeout = null;
    this.onload = null;
    this.onprogress = null;
    this.onabort = null;
  }
  ShimXHR.UNSENT = 0; ShimXHR.OPENED = 1; ShimXHR.HEADERS_RECEIVED = 2; ShimXHR.LOADING = 3; ShimXHR.DONE = 4;
  ShimXHR.prototype.open = function (method, url, async) {
    this._method = method || 'GET';
    this._rawUrl = String(url);
    let u = null;
    try { u = new URL(this._rawUrl, location.href); } catch (e) {}
    this._local = isLocalMediaUrl(u);
    if (!this._local) {
      const n = new NativeXHR();
      const self = this;
      this._native = n;
      n.onreadystatechange = () => {
        self.readyState = n.readyState; self.status = n.status; self.statusText = n.statusText;
        self.response = n.response; self.responseURL = n.responseURL;
        if (n.responseType === '' || n.responseType === 'text') { try { self.responseText = n.responseText; } catch (e) {} }
        if (typeof self.onreadystatechange === 'function') { try { self.onreadystatechange(); } catch (e) { console.error(tag, css, 'xhr callback error', e); } }
      };
      n.onerror = (e) => { if (typeof self.onerror === 'function') self.onerror(e); };
      n.ontimeout = (e) => { if (typeof self.ontimeout === 'function') self.ontimeout(e); };
      n.onprogress = (e) => { if (typeof self.onprogress === 'function') self.onprogress(e); };
      n.upload.onprogress = (e) => { if (self.upload && typeof self.upload.onprogress === 'function') self.upload.onprogress(e); };
      n.open(method, url, async);
      return;
    }
    this.readyState = 1;
  };
  ShimXHR.prototype.setRequestHeader = function (k, v) {
    if (this._native) { this._native.setRequestHeader(k, v); return; }
    this._reqHeaders[k] = (this._reqHeaders[k] ? this._reqHeaders[k] + ', ' : '') + v;
  };
  ShimXHR.prototype.overrideMimeType = function (m) {
    if (this._native) { this._native.overrideMimeType(m); return; }
    this._overrideMime = m;
  };
  ShimXHR.prototype.getAllResponseHeaders = function () {
    if (this._native) return this._native.getAllResponseHeaders();
    return this._respHeaders.map(([k, v]) => k + ': ' + v).join('\r\n');
  };
  ShimXHR.prototype.getResponseHeader = function (k) {
    if (this._native) return this._native.getResponseHeader(k);
    const lk = String(k).toLowerCase();
    const e = this._respHeaders.find(([hk]) => String(hk).toLowerCase() === lk);
    return e ? e[1] : null;
  };
  ShimXHR.prototype.abort = function () {
    this._aborted = true;
    if (this._native) this._native.abort();
  };
  ShimXHR.prototype.send = function (body) {
    if (this._native) {
      if (this.responseType) this._native.responseType = this.responseType;
      this._native.withCredentials = this.withCredentials;
      if (this.timeout) this._native.timeout = this.timeout;
      this._native.send(body == null ? null : body);
      return;
    }
    const self = this;
    let u;
    try { u = new URL(this._rawUrl, location.href); } catch (e) { u = { pathname: this._rawUrl, search: '' }; }
    const target = mediaTarget(u);
    const id = nextHttpId++;
    let payload = body;
    if (payload == null) payload = null;
    else if (ArrayBuffer.isView(payload)) payload = payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
    httpReqs.set(id, {
      resolve: (m) => {
        if (self._aborted) return;
        self._respHeaders = m.headers || [];
        self.status = m.status;
        self.statusText = m.statusText || '';
        self.responseURL = self._rawUrl;
        const buf = m.body || new ArrayBuffer(0);
        self.readyState = 2;
        if (typeof self.onreadystatechange === 'function') { try { self.onreadystatechange(); } catch (e) {} }
        if (self._aborted) return;
        if (self.responseType === 'arraybuffer') {
          self.response = buf;
        } else if (self.responseType === 'blob') {
          self.response = new Blob([buf], { type: self.getResponseHeader('content-type') || '' });
        } else {
          const bytes = new Uint8Array(buf);
          let s = '';
          const chunk = 0x8000;
          for (let i = 0; i < bytes.length; i += chunk) {
            s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
          }
          self.responseText = s;
          self.response = self.responseType === 'json' ? JSON.parse(s) : s;
        }
        self.readyState = 4;
        if (typeof self.onreadystatechange === 'function') { try { self.onreadystatechange(); } catch (e) {} }
        if (typeof self.onload === 'function') { try { self.onload(); } catch (e) {} }
      },
      reject: (err) => {
        if (self._aborted) return;
        self.status = 0;
        self.readyState = 4;
        if (typeof self.onerror === 'function') { try { self.onerror(err); } catch (e) {} }
        else if (typeof self.onreadystatechange === 'function') { try { self.onreadystatechange(); } catch (e) {} }
      },
    });
    popup.postMessage({ __washim: 1, type: 'http', id, url: target, method: this._method || 'GET', headers: this._reqHeaders, body: payload }, '*');
  };

  const onShimMessage = (ev) => {
    const m = ev.data;
    if (ev.source !== popup || !m || m.__washim !== 1) return;
    if (m.type === 'http-response') {
      const r = httpReqs.get(m.id);
      if (!r) return;
      httpReqs.delete(m.id);
      if (m.error) r.reject(m.error);
      else r.resolve(m);
      return;
    }
    const s = socks.get(m.id);
    if (s && (m.type === 'open' || m.type === 'message' || m.type === 'close' || m.type === 'error')) {
      s._onShim(m);
    }
  };
  window.addEventListener('message', onShimMessage);
  window.WebSocket = PrivateServerWebSocket;
  window.XMLHttpRequest = ShimXHR;

  // ── 3. Noise certificate check -> trust the local CA root ──────────────
  const V = require('WAVerifyChainCertificateWA6');
  const dp = require('decodeProtobuf');
  const Cert = require('WACert.pb');
  const Sig = require('WASignalSignatures');
  const Keys = require('WASignalKeys');
  const Hex = require('WAHex');
  const RO = require('WAResultOrError');

  const origVerify = V.verifyChainCertificateWA6;
  const toBytes = (x) => {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return new Uint8Array(x);
  };

  V.verifyChainCertificateWA6 = function (certificate, serverStatic) {
    const fail = (why) => {
      warn('certificate rejected:', why);
      return RO.makeError('invalid-certificate');
    };
    let chain;
    try {
      chain = dp.decodeProtobuf(Cert.CertChainSpec, certificate);
    } catch (e) {
      return fail('decode: ' + e);
    }
    const intermediate = chain && chain.intermediate;
    const leaf = chain && chain.leaf;
    if (!intermediate || !leaf) return fail('missing-certificate');

    const inter = V.parseCertificateWA6(intermediate);
    if (!inter.success) return fail('invalid-intermediate');
    if (inter.value.issuerSerial !== 0) return fail('intermediate-not-issued-by-root');
    const rootKey = Keys.serializeIdentity(new Uint8Array(Hex.parseHex(CA_ROOT_HEX)));
    if (!Sig.verifyMsgSignalVariant(rootKey, toBytes(inter.value.details), inter.value.signature)) {
      return fail('intermediate-bad-signature');
    }

    const leafCert = V.parseCertificateWA6(leaf);
    if (!leafCert.success) return fail('invalid-leaf');
    if (leafCert.value.issuerSerial !== inter.value.serial) return fail('leaf-not-issued-by-intermediate');
    const interKey = Keys.serializeIdentity(new Uint8Array(inter.value.key));
    if (!Sig.verifyMsgSignalVariant(interKey, toBytes(leafCert.value.details), leafCert.value.signature)) {
      return fail('leaf-bad-signature');
    }

    const a = toBytes(leafCert.value.key);
    const b = toBytes(serverStatic);
    if (a.length !== b.length) return fail('leaf-key-length');
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    if (diff !== 0) return fail('leaf-key-does-not-match-handshake-static');

    log('server certificate verified against local CA root');
    return RO.makeResult({ leaf: leafCert.value, intermediate: inter.value });
  };

  // ── 4. keep the Noise prologue free of edge-routing (ED) bytes ─────────
  const NI = require('WAWebNoiseInfoWorkerCompatible');
  const origGetNoiseInfo = NI.getNoiseInfo;
  const origGetNoiseInfoForLogin = NI.getNoiseInfoForLogin;
  const stripEdge = async (fn, arg) => {
    const ni = await fn(arg);
    if (ni && typeof ni === 'object' && 'edgeRouting' in ni) {
      try { delete ni.edgeRouting; } catch (e) {}
    }
    return ni;
  };
  NI.getNoiseInfo = () => stripEdge(origGetNoiseInfo);
  NI.getNoiseInfoForLogin = (x) => stripEdge(origGetNoiseInfoForLogin, x);

  // ── 5. reconnect through the shim ──────────────────────────────────────
  const comms = require('WAComms');
  const CloseReason = require('WAWebAppCommsCloseReason').AppCommsCloseReason;
  const inst = typeof comms.getComms === 'function' ? comms.getComms() : null;
  log('forcing comms reconnect (was socketId=' + (inst && inst.socketId) + ')');
  try {
    if (inst && inst.socket) inst.socket.close(CloseReason.ReconnectSocket || 'reconnect_socket');
  } catch (e) {
    warn('closing old socket failed', e);
  }
  comms.forceResetSocketLoop();

  // ── 5b. upload prekeys right after login ──────────────────────────────
  // The Android primary sends its initial encrypted history sync as soon as
  // pair-device completes, and needs this companion's Signal prekey bundle to
  // encrypt it. WA Web only runs its "KeyUpload" passive task on a passive
  // reconnect, not on a fresh pairing login, so the phone gets a 404 on the
  // bundle fetch and never sends history sync -> WA Web eventually hits
  // INITIAL_HISTORY_SYNC_TIMEOUT and logs out. Force the upload once logged in.
  const UploadPreKeys = require('WAWebUploadPreKeysJob');
  const UserUtils = require('WAWebUserUtils');
  let prekeyUploaded = false;
  const prekeyTimer = setInterval(async () => {
    if (prekeyUploaded || !UserUtils.hasLoggedIn()) return;
    try {
      const ss = require('WAWebSignalStoreApi').waSignalStore;
      if (await ss.getServerHasPreKeys()) { prekeyUploaded = true; return; }
      if (!comms.isSocketConnected()) return;
      prekeyUploaded = true; // only try once per install
      log('logged in - uploading prekey bundle for the phone\'s history sync');
      await UploadPreKeys.uploadPreKeys();
    } catch (e) {
      prekeyUploaded = false; // retry on next tick
      warn('prekey upload failed (will retry)', e);
    }
  }, 1000);

  // ── 5c. simulated-account critical bootstrap completion ───────────────
  // Accounts linked via Web UI code approval with no real primary phone have no
  // device 0 to supply SettingPushName patches/history. Left alone, WA Web stalls
  // on "Loading your chats" and logs itself out after the 180s critical timeout.
  // Detect ONLY accounts whose companion identity key belongs to a server-side
  // simulated account (no device 0), cancel the timeout, and run WA Web's own
  // critical-sync completion hooks. Real-primary accounts never match.
  const simHttp = new Map();
  let nextSimId = 1;
  let simDone = false;
  let loadingSince = null;
  const onSimHttpMsg = (ev) => {
    const m = ev.data;
    if (!m || m.__washim !== 1 || m.type !== 'http-response' || !simHttp.has(m.id)) return;
    const entry = simHttp.get(m.id);
    simHttp.delete(m.id);
    clearTimeout(entry.timer);
    try {
      entry.resolve(JSON.parse(new TextDecoder().decode(new Uint8Array(m.body || new ArrayBuffer(0)))));
    } catch (e) { entry.resolve(null); }
  };
  window.addEventListener('message', onSimHttpMsg);
  const popupGetJson = (path) => new Promise((resolve) => {
    const id = 'simhttp-' + (nextSimId++);
    const timer = setTimeout(() => { if (simHttp.has(id)) { simHttp.delete(id); resolve(null); } }, 5000);
    simHttp.set(id, { resolve, timer });
    try {
      popup.postMessage({ __washim: 1, type: 'http', id, method: 'GET', url: ORIGIN + path, headers: {} }, '*');
    } catch (e) { clearTimeout(timer); simHttp.delete(id); resolve(null); }
  });
  const toStdB64 = (pk) => {
    if (typeof pk === 'string') return pk;
    let bytes;
    if (pk instanceof ArrayBuffer) bytes = new Uint8Array(pk);
    else if (ArrayBuffer.isView(pk)) bytes = new Uint8Array(pk.buffer, pk.byteOffset, pk.byteLength);
    else return null;
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  };
  const simTimer = setInterval(async () => {
    if (simDone) { clearInterval(simTimer); return; }
    try {
      if (!UserUtils.hasLoggedIn()) return;
      if (!document.body.innerText.includes('Loading your chats')) { loadingSince = null; return; }
      if (!loadingSince) { loadingSince = Date.now(); return; }
      if (Date.now() - loadingSince < 5000) return;
      const appPrefs = require('WAWebUserPrefsAppStateSync');
      if (appPrefs.getAllCriticalDataSynced && appPrefs.getAllCriticalDataSynced()) { simDone = true; return; }
      const ss = require('WAWebSignalStoreApi').waSignalStore;
      const info = await ss.getRegistrationInfo();
      const ownB64 = info && info.identityKeyPair ? toStdB64(info.identityKeyPair.pubKey) : null;
      if (!ownB64) return;
      const res = await popupGetJson('/api/simulated_accounts');
      if (!res || !Array.isArray(res.identity_pubs) || !res.identity_pubs.includes(ownB64)) return;
      simDone = true;
      clearInterval(simTimer);
      log('simulated account (no primary phone) detected - completing local critical sync');
      try { const SB = require('WAWebSyncBootstrap'); if (SB.$7) { self.clearTimeout(SB.$7); SB.$7 = null; } } catch (e) {}
      try { await require('WAWebSyncBootstrap').setSyncDCriticalSynced(); } catch (e) {}
      try { await appPrefs.setAllCriticalDataSynced(); } catch (e) {}
      try {
        const B = require('WAWebBackendEventBus').BackendEventBus;
        B.triggerCriticalSyncDone();
        if (B.triggerInitialChatHistorySynced) B.triggerInitialChatHistorySynced();
      } catch (e) {}
    } catch (e) { warn('simulated bootstrap check failed', e); }
  }, 2000);

  // ── 6. restore helper ──────────────────────────────────────────────────
  window.__waPrivShim = {
    popup,
    origin: ORIGIN,
    tunnel: ORIGIN === PRIV_SERVER ? null : ORIGIN,
    caRoot: CA_ROOT_HEX,
    wsTarget: WS_TARGET,
    restore() {
      clearInterval(prekeyTimer);
      clearInterval(simTimer);
      window.removeEventListener('message', onSimHttpMsg);
      for (const [, e] of simHttp) clearTimeout(e.timer);
      simHttp.clear();
      window.removeEventListener('message', onShimMessage);
      window.WebSocket = NativeWebSocket;
      window.fetch = NativeFetch;
      window.XMLHttpRequest = NativeXHR;
      httpReqs.clear();
      V.verifyChainCertificateWA6 = origVerify;
      NI.getNoiseInfo = origGetNoiseInfo;
      NI.getNoiseInfoForLogin = origGetNoiseInfoForLogin;
      try { popup.close(); } catch (e) {}
      delete window.__waPrivShim;
      log('restored native WebSocket / certificate check');
    },
  };

  log('installed - WA Web will now connect to ' + WS_TARGET + ' through the shim popup');
  return 'ok';
})();
