// Veilgate client tunnel. Wrap any project's API with one object:
//
//   import { VeilgateTunnel } from '@veilgate-io/client';
//   const tunnel = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => localStorage.token });
//   const me  = await tunnel.json('GET', '/users/me');       // throws on non-2xx, returns parsed body
//   const res = await tunnel.call('GET', '/users/me');       // returns { status, body }
//
// It handshakes lazily on the first call, negotiates a cipher suite, and re-handshakes
// transparently when the server forgets the session. See SPEC.md.
import {
  VERSION, SUITES, DEFAULT_SUITES, DEFAULT_PAD, deriveKeys, sealRequest, openResponse, toB64, fromB64, fromB64url, glob,
  concat, utf8, fromUtf8, padJson, openKeys, sealEnvelope, openEnvelope, AAD_OPEN, AAD_OPENED, ENVELOPE_NONCE, canInflate,
} from '@veilgate-io/core';
import { install } from './install.js';
import { VeilgateSocket, socketUrl } from './socket.js';

export class VeilgateError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

/** Default handshake JSON field names. The `fields` option renames these on the wire only. */
const DEFAULT_FIELDS = { v: 'v', suites: 'suites', pk: 'pk', suite: 'suite', sid: 'sid', ct: 'ct' };

/**
 * A body that travels as bytes: `{ bytes, type }`, or null for a JSON value. `type` is the
 * Content-Type the body implies (a form's boundary, a file's type), used when none was given.
 */
async function rawBody(body) {
  if (body === undefined || body === null || typeof body !== 'object') return null;
  if (body instanceof ArrayBuffer) return { bytes: new Uint8Array(body) };
  if (ArrayBuffer.isView(body)) return { bytes: new Uint8Array(body.buffer, body.byteOffset, body.byteLength) };
  if (typeof Blob !== 'undefined' && body instanceof Blob) return { bytes: new Uint8Array(await body.arrayBuffer()), type: body.type || undefined };
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return { bytes: utf8(body.toString()), type: 'application/x-www-form-urlencoded;charset=UTF-8' };
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    // Let the platform write the multipart body and choose its boundary.
    const encoded = new Response(body);
    return { bytes: new Uint8Array(await encoded.arrayBuffer()), type: encoded.headers.get('content-type') };
  }
  return null;
}
/** `headers` with a Content-Type, unless the caller set one. */
function withType(headers, type) {
  if (!type || Object.keys(headers ?? {}).some((k) => k.toLowerCase() === 'content-type')) return headers;
  return { ...headers, 'Content-Type': type };
}

/** Send with XMLHttpRequest, which reports how much has been sent and received. Resolves like fetch. */
function xhrSend(Xhr, url, init, hooks) {
  return new Promise((resolve, reject) => {
    const xhr = new Xhr();
    xhr.open(init.method, url);
    xhr.responseType = 'arraybuffer';
    if (init.credentials === 'include') xhr.withCredentials = true;
    for (const [name, value] of Object.entries(init.headers)) xhr.setRequestHeader(name, value);
    if (hooks.onUpload) xhr.upload.onprogress = (ev) => hooks.onUpload(ev.loaded, ev.total);
    if (hooks.onDownload) xhr.onprogress = (ev) => hooks.onDownload(ev.loaded, ev.lengthComputable ? ev.total : 0);
    xhr.onload = () => {
      const buffer = xhr.response ?? new ArrayBuffer(0);
      resolve({
        status: xhr.status,
        ok: xhr.status >= 200 && xhr.status < 300,
        arrayBuffer: async () => buffer,
        json: async () => JSON.parse(fromUtf8(new Uint8Array(buffer))),
      });
    };
    xhr.onerror = xhr.ontimeout = () => reject(new TypeError('veilgate: network error'));
    xhr.onabort = () => reject(new DOMException('The request was aborted.', 'AbortError'));
    if (init.signal) {
      if (init.signal.aborted) { reject(new DOMException('The request was aborted.', 'AbortError')); return; }
      init.signal.addEventListener('abort', () => xhr.abort(), { once: true });
    }
    xhr.send(init.body);
  });
}

export class VeilgateTunnel {
  /**
   * @param {object} o
   * @param {string} [o.baseUrl='']      where the open and call endpoints live (e.g. '/pq' or 'https://gw/pq')
   * @param {() => string} o.getToken    returns the access token (never sent; salts the key schedule)
   * @param {string[]} [o.suites]        preferred cipher suites, best first
   * @param {typeof fetch} [o.transport] injectable fetch (tests / non-browser); defaults to global fetch
   * @param {string[]} [o.only]          tunnel only these paths (globs: '/auth/**' = any depth, single '*' = one segment);
   *                                     everything else goes out as an ordinary request. Default: tunnel all.
   * @param {string} [o.plainBaseUrl=''] where non-tunnelled paths are sent (prefix for the plain request)
   * @param {boolean} [o.enabled=true]   false = no tunnel at all: every call goes out as an ordinary request with the
   *                                     same return shape. Lets one code path serve environments with and without Veilgate.
   * @param {string} [o.openPath='/open'] plaintext handshake segment appended to baseUrl; must match the server
   * @param {string} [o.callPath='/call'] encrypted-record segment appended to baseUrl; must match the server
   * @param {string} [o.sessionHeader='']  header carrying the session id; by default there is none and the
   *                                     session id is the first 16 bytes of the request body. Must match the server
   * @param {'omit'|'same-origin'|'include'} [o.credentials]  `credentials` of the tunnel's own requests; 'omit' keeps
   *                                     cookies off the outer request (they would travel outside the record)
   * @param {object} [o.fields]          rename handshake JSON fields (partial map merged over defaults); must match the server
   * @param {number} [o.pad=256]         pad request records to a multiple of this many bytes, so their length does not
   *                                     tell requests apart; 0 = no padding
   * @param {string} [o.wsPath='/ws']    WebSocket segment appended to baseUrl; must match the server
   * @param {typeof WebSocket} [o.WebSocket]  WebSocket implementation for `webSocket()`; defaults to the global one
   */
  constructor({ baseUrl = '', getToken, suites = DEFAULT_SUITES, transport, only, plainBaseUrl = '', enabled = true,
    openPath = '/open', callPath = '/call', sessionHeader = '', fields, pad = DEFAULT_PAD, wsPath = '/ws', WebSocket, credentials } = {}) {
    this.enabled = enabled !== false;
    if (this.enabled && typeof getToken !== 'function') throw new Error('getToken() is required');
    this.base = baseUrl.replace(/\/$/, '');
    this.getToken = getToken;
    this.suites = suites.filter((s) => SUITES[s]);
    if (!this.suites.length) throw new Error('no known cipher suites');
    this.transport = transport || ((...a) => globalThis.fetch(...a));
    /** Whether the tunnel sends with the platform's own fetch (then it can also report progress). */
    this.defaultTransport = !transport;
    this.NativeXhr = globalThis.XMLHttpRequest;
    this.only = only && only.length ? only.map(glob) : null;
    this.plainBase = plainBaseUrl.replace(/\/$/, '');
    // Plaintext handshake naming. Only changes how the handshake looks on the wire; the crypto and the
    // encrypted records are unchanged. These must match the server's configuration.
    this.openPath = openPath;
    this.callPath = callPath;
    this.sessionHeader = sessionHeader || '';
    // `credentials: 'omit'` keeps cookies off the tunnel's own requests.
    this.outer = credentials ? { credentials } : {};
    this.fields = { ...DEFAULT_FIELDS, ...(fields || {}) };
    this.pad = pad;
    this.wsPath = wsPath;
    this.WebSocket = WebSocket;
    this.session = null;
    this.pending = null;
  }

  /** Does this path travel inside the tunnel? (Always true unless `only` was given or the tunnel is disabled.) */
  tunnels(path) { return this.enabled && (!this.only || this.only.some((re) => re.test(path.split('?')[0]))); }

  // An ordinary request for a path outside `only`: same { status, body } shape, protected by TLS alone.
  async #plain(method, path, body, opts) {
    const headers = { ...(opts.headers || {}) };
    const init = { method, headers };
    if (body !== undefined && body !== null) {
      if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await this.transport(`${this.plainBase}${path}`, init);
    const text = await res.text();
    let out;
    if (text) { try { out = JSON.parse(text); } catch { out = text; } }
    const responseHeaders = {};
    if (typeof res.headers?.forEach === 'function') res.headers.forEach((value, name) => { responseHeaders[name.toLowerCase()] = value; });
    return { status: res.status, body: out, headers: responseHeaders };
  }

  /** Forget the keys (logout, wrong token, server restart). */
  reset() { this.session = null; this.pending = null; }

  /**
   * Perform the handshake now instead of on the first call (for example while the page loads), so
   * the first call does not wait for it. Resolves once the session exists; safe to call repeatedly.
   */
  async connect() {
    if (this.enabled) await this.#ensure();
  }

  /**
   * Open a WebSocket to `path` on the server, through the tunnel. The returned object behaves like
   * a browser WebSocket; path, headers, subprotocols and every message are encrypted.
   * @param {string} path  e.g. '/chat?room=1'
   * @param {{ protocols?: string | string[], headers?: Record<string, string> }} [options]
   */
  webSocket(path, options) {
    if (!this.enabled) throw new Error('veilgate: webSocket() needs the tunnel (enabled: false)');
    const WS = this.WebSocket || globalThis.WebSocket;
    if (typeof WS !== 'function') throw new Error('veilgate: no WebSocket implementation; pass one as the `WebSocket` option');
    return new VeilgateSocket({
      url: socketUrl(this.base, this.wsPath),
      WebSocket: WS,
      pad: this.pad,
      ensure: () => this.#ensure(),
      forget: (session) => { if (this.session === session) this.reset(); },
    }, path, options);
  }

  /** { suite, level, since } once connected, else null — for a status indicator. */
  get status() { return this.session ? { suite: this.session.suite.id, level: this.session.suite.level, since: this.session.since } : null; }

  #ensure() {
    if (this.session) return Promise.resolve(this.session);
    this.pending ||= this.#handshake(this.suites).finally(() => { this.pending = null; });
    return this.pending;
  }

  /**
   * @param preference  suites in order; the first is the one we send a public key for.
   * When the server asks for a different suite (426), we retry with that suite moved to the front,
   * so `offered[0]` always matches the pk we send.
   */
  async #handshake(preference, depth = 0) {
    if (depth > 3) throw new VeilgateError(400, 'suite negotiation failed', 'negotiation');
    const f = this.fields;
    const suite = SUITES[preference[0]];
    const token = this.getToken();
    const kp = suite.kem.keygen();
    const pk = new Uint8Array(kp.publicKey);
    // Both handshake messages are sealed with keys of the token: nothing readable, and nobody
    // without the token can forge a reply (a forged 426 could otherwise lower the suite).
    const envelope = await openKeys(token);
    const request = await sealEnvelope(envelope.c2s, AAD_OPEN, padJson(utf8(JSON.stringify({ [f.v]: VERSION, [f.suites]: preference, [f.pk]: toB64(pk) })), this.pad));
    const res = await this.transport(`${this.base}${this.openPath}`, {
      ...this.outer, method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: request,
    });
    let json = {};
    if (res.status === 200 || res.status === 426) {
      try {
        const reply = new Uint8Array(await res.arrayBuffer());
        json = JSON.parse(fromUtf8(await openEnvelope(envelope.s2c, concat(AAD_OPENED, request.subarray(0, ENVELOPE_NONCE)), reply)));
      } catch { throw new VeilgateError(502, 'handshake reply did not decrypt', 'handshake'); }
    } else {
      json = await res.json().catch(() => ({}));
    }
    if (res.status === 401) throw new VeilgateError(401, 'access token rejected', 'unauthorized');
    if (res.status === 426) {
      const asked = json[f.suite];
      // Only move to a suite this client was configured to allow — never silently change policy.
      if (!asked || !this.suites.includes(asked)) {
        throw new VeilgateError(426, `server requires suite ${asked || '?'}, which this client does not allow`, 'suite_required');
      }
      // Retry with the requested suite first, keeping the rest as fallbacks.
      const reordered = [asked, ...preference.filter((s) => s !== asked)];
      return this.#handshake(reordered, depth + 1);
    }
    if (res.status === 429 && json.error === 'locked') throw new VeilgateError(429, 'locked out after too many failed logins', 'locked');
    if (res.status === 429) throw new VeilgateError(429, 'too many handshakes from this client; retry later', 'rate_limited');
    if (!res.ok || !json[f.sid] || !json[f.ct] || !SUITES[json[f.suite]]) throw new VeilgateError(res.status, json.error || `handshake failed (${res.status})`, 'handshake');
    const chosen = SUITES[json[f.suite]];
    const ct = fromB64(json[f.ct]);
    if (ct.length !== chosen.cipherText) throw new VeilgateError(400, 'bad ciphertext length', 'handshake');
    const shared = chosen.kem.decapsulate(ct, kp.secretKey);
    const keys = await deriveKeys(chosen, new Uint8Array(shared), token, pk, ct);
    this.session = { sid: json[f.sid], sidBytes: fromB64url(json[f.sid]), suite: chosen, keys, ctr: 0, since: Date.now() };
    return this.session;
  }

  /**
   * One tunnelled call. Returns { status, body, headers }. Throws VeilgateError on tunnel-level failures.
   * `body` is any JSON value (sent as-is inside the record, SPEC.md §5); `opts.headers` are request
   * headers that travel inside the tunnel (e.g. Authorization) and are restored by the gateway.
   */
  async call(method, path, body, opts = {}) {
    if (!this.tunnels(path)) return this.#plain(method, path, body, opts);
    const raw = await rawBody(body);
    const out = await this.#exchange(method, path, raw ? undefined : body, raw ? withType(opts.headers, raw.type) : opts.headers, raw?.bytes, { signal: opts.signal });
    return { status: out.s, body: out.bytes ?? out.b, headers: out.h && typeof out.h === 'object' ? out.h : {} };
  }

  /**
   * `fetch` through the tunnel: the same arguments, and a standard `Response` back, so `blob()`,
   * `arrayBuffer()`, `json()` and `text()` work as usual. The body may be anything `fetch` takes
   * (a string, `FormData`, a `Blob` or `File`, `URLSearchParams`, an `ArrayBuffer`) and reaches the
   * application byte for byte. Paths the tunnel does not cover, and other origins, go out as an
   * ordinary request.
   */
  async fetch(input, init = {}) {
    const request = typeof Request !== 'undefined' && input instanceof Request ? input : null;
    const path = this.pathOf(request ? request.url : String(input));
    if (path === null) return this.transport(input, init);
    const method = String(init.method ?? request?.method ?? 'GET').toUpperCase();
    const headers = {};
    const source = init.headers ?? request?.headers;
    if (source) new Headers(source).forEach((value, name) => { headers[name] = value; });
    let body = init.body;
    if (body === undefined && request && method !== 'GET' && method !== 'HEAD') body = await request.arrayBuffer();
    if (!this.tunnels(path)) {
      return this.transport(`${this.plainBase}${path}`, { ...init, method, headers: source ? headers : undefined, body: body ?? undefined });
    }
    const res = await this.request(method, path, { headers, body: body ?? undefined, signal: init.signal ?? request?.signal });
    const responseHeaders = new Headers();
    for (const [name, value] of Object.entries(res.headers)) for (const v of Array.isArray(value) ? value : [value]) responseHeaders.append(name, String(v));
    const status = res.status >= 200 && res.status <= 599 ? res.status : 502;
    const empty = method === 'HEAD' || status === 204 || status === 205 || status === 304;
    return new Response(empty ? null : res.bytes ?? null, { status, headers: responseHeaders });
  }

  /**
   * One tunnelled request with the body as `fetch` and `XMLHttpRequest` take it: a string is the
   * body text itself (not a JSON value), and `FormData`, `Blob`, `URLSearchParams` and buffers are
   * sent byte for byte. Returns `{ status, headers, bytes }`; `bytes` is the response body, or
   * undefined when it is empty. `onUpload(loaded, total)` and `onDownload(loaded, total)` report
   * the progress of the transfer.
   */
  async request(method, path, { headers = {}, body, signal, onUpload, onDownload } = {}) {
    const raw = typeof body === 'string' ? { bytes: utf8(body), type: 'text/plain;charset=UTF-8' } : await rawBody(body);
    if (body != null && !raw) throw new TypeError('veilgate: this kind of request body cannot be sent');
    const out = await this.#exchange(method, path, undefined, raw ? withType(headers, raw.type) : headers, raw?.bytes.length ? raw.bytes : undefined, { signal, onUpload, onDownload });
    const responseHeaders = {};
    if (out.h && typeof out.h === 'object') for (const [name, value] of Object.entries(out.h)) responseHeaders[name.toLowerCase()] = value;
    const type = String(responseHeaders['content-type'] ?? '');
    let bytes = out.bytes;
    if (!bytes && out.b !== undefined) bytes = utf8(typeof out.b === 'string' && !type.includes('json') ? out.b : JSON.stringify(out.b));
    return { status: out.s, headers: responseHeaders, bytes };
  }

  /**
   * Make the page's own `fetch` and `XMLHttpRequest` (so axios and every other HTTP library) use the
   * tunnel for the paths it covers, with no change to the calling code. Returns a function that
   * undoes it.
   */
  install(target = globalThis) { return install(this, target); }

  /**
   * The API path of a request target, or null when it is not addressed to this API: another
   * origin, or outside the path of `plainBaseUrl`.
   */
  pathOf(target) {
    const here = globalThis.location?.href;
    let url, api;
    try {
      url = new URL(target, here);
      api = new URL(this.plainBase || '/', here);
    } catch {
      return target.startsWith('/') && !target.startsWith('//') ? target : null;
    }
    if (url.origin !== api.origin) return null;
    const prefix = api.pathname.replace(/\/$/, '');
    const path = url.pathname + url.search;
    if (!prefix) return path;
    return path.startsWith(`${prefix}/`) ? path.slice(prefix.length) : null;
  }

  /** Seal one request, send it, and open the answer. Renews the session once or twice when the server asks. */
  async #exchange(method, path, body, headers, bytes, hooks = {}) {
    for (let attempt = 0; ; attempt++) {
      const s = await this.#ensure();
      const ctr = ++s.ctr;
      const record = await sealRequest(s.keys, ctr, { m: method, p: path, b: body, h: headers, ...(canInflate ? { z: 1 } : {}) }, this.pad, bytes);
      // The session id travels in front of the record, unless a session header is configured.
      const init = this.sessionHeader
        ? { ...this.outer, method: 'POST', headers: { 'Content-Type': 'application/octet-stream', [this.sessionHeader]: s.sid }, body: record }
        : { ...this.outer, method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: concat(s.sidBytes, record) };
      if (hooks.signal) init.signal = hooks.signal;
      // Progress is read from the platform's XMLHttpRequest: the record is as long as the body it carries.
      const watched = (hooks.onUpload || hooks.onDownload) && this.defaultTransport && this.NativeXhr;
      const res = watched ? await xhrSend(this.NativeXhr, `${this.base}${this.callPath}`, init, hooks) : await this.transport(`${this.base}${this.callPath}`, init);
      if (res.status === 200) {
        const buf = new Uint8Array(await res.arrayBuffer());
        let out;
        try { out = await openResponse(s.keys, ctr, buf); }
        catch { throw new VeilgateError(502, 'response did not decrypt — the connection may be tampered', 'decrypt'); }
        return out;
      }
      // Decide by the error code; a server that sends none (errorCodes: false) is read by its status.
      const code = (await res.json().catch(() => ({}))).error ?? (res.status === 401 ? 'pq_session' : res.status === 409 ? 'pq_replay' : undefined);
      if ((code === 'pq_session' || code === 'pq_replay') && attempt < 2) { if (code === 'pq_session' && this.session === s) this.reset(); continue; }
      if (res.status === 401) { this.reset(); throw new VeilgateError(401, 'access token rejected', 'unauthorized'); }
      if (res.status === 429) throw new VeilgateError(429, 'locked out after too many failed logins', 'locked');
      throw new VeilgateError(res.status, code || `request failed (${res.status})`, code);
    }
  }

  /** Convenience wrappers. json() throws on non-2xx with the server's error body. */
  get(path, opts) { return this.json('GET', path, undefined, opts); }
  del(path, opts) { return this.json('DELETE', path, undefined, opts); }
  post(path, body, opts) { return this.json('POST', path, body, opts); }
  put(path, body, opts) { return this.json('PUT', path, body, opts); }
  patch(path, body, opts) { return this.json('PATCH', path, body, opts); }
  async json(method, path, body, opts) {
    const { status, body: b } = await this.call(method, path, body, opts);
    if (status < 200 || status >= 300) throw new VeilgateError(status, (b && b.error) || `HTTP ${status}`, 'http');
    return b;
  }
}
