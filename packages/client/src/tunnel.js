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
  VERSION, SUITES, DEFAULT_SUITES, DEFAULT_PAD, deriveKeys, sealRequest, openResponse, toB64, fromB64, glob,
} from '@veilgate-io/core';
import { VeilgateSocket, socketUrl } from './socket.js';

export class VeilgateError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

/** Default handshake JSON field names. The `fields` option renames these on the wire only. */
const DEFAULT_FIELDS = { v: 'v', suites: 'suites', pk: 'pk', suite: 'suite', sid: 'sid', ct: 'ct' };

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
   * @param {string} [o.sessionHeader='X-PQ-Session'] header carrying the session id; must match the server
   * @param {object} [o.fields]          rename handshake JSON fields (partial map merged over defaults); must match the server
   * @param {number} [o.pad=256]         pad request records to a multiple of this many bytes, so their length does not
   *                                     tell requests apart; 0 = no padding
   * @param {string} [o.wsPath='/ws']    WebSocket segment appended to baseUrl; must match the server
   * @param {typeof WebSocket} [o.WebSocket]  WebSocket implementation for `webSocket()`; defaults to the global one
   */
  constructor({ baseUrl = '', getToken, suites = DEFAULT_SUITES, transport, only, plainBaseUrl = '', enabled = true,
    openPath = '/open', callPath = '/call', sessionHeader = 'X-PQ-Session', fields, pad = DEFAULT_PAD, wsPath = '/ws', WebSocket } = {}) {
    this.enabled = enabled !== false;
    if (this.enabled && typeof getToken !== 'function') throw new Error('getToken() is required');
    this.base = baseUrl.replace(/\/$/, '');
    this.getToken = getToken;
    this.suites = suites.filter((s) => SUITES[s]);
    if (!this.suites.length) throw new Error('no known cipher suites');
    this.transport = transport || ((...a) => globalThis.fetch(...a));
    this.only = only && only.length ? only.map(glob) : null;
    this.plainBase = plainBaseUrl.replace(/\/$/, '');
    // Plaintext handshake naming. Only changes how the handshake looks on the wire; the crypto and the
    // encrypted records are unchanged. These must match the server's configuration.
    this.openPath = openPath;
    this.callPath = callPath;
    this.sessionHeader = sessionHeader;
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
    const res = await this.transport(`${this.base}${this.openPath}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ [f.v]: VERSION, [f.suites]: preference, [f.pk]: toB64(pk) }),
    });
    const json = await res.json().catch(() => ({}));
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
    if (res.status === 429 && json.error === 'rate_limited') throw new VeilgateError(429, 'too many handshakes from this client; retry later', 'rate_limited');
    if (res.status === 429) throw new VeilgateError(429, 'locked out after too many failed logins', 'locked');
    if (!res.ok || !json[f.sid] || !json[f.ct] || !SUITES[json[f.suite]]) throw new VeilgateError(res.status, json.error || `handshake failed (${res.status})`, 'handshake');
    const chosen = SUITES[json[f.suite]];
    const ct = fromB64(json[f.ct]);
    if (ct.length !== chosen.cipherText) throw new VeilgateError(400, 'bad ciphertext length', 'handshake');
    const shared = chosen.kem.decapsulate(ct, kp.secretKey);
    const keys = await deriveKeys(chosen, new Uint8Array(shared), token, pk, ct);
    this.session = { sid: json[f.sid], suite: chosen, keys, ctr: 0, since: Date.now() };
    return this.session;
  }

  /**
   * One tunnelled call. Returns { status, body, headers }. Throws VeilgateError on tunnel-level failures.
   * `body` is any JSON value (sent as-is inside the record, SPEC.md §5); `opts.headers` are request
   * headers that travel inside the tunnel (e.g. Authorization) and are restored by the gateway.
   */
  async call(method, path, body, opts = {}) {
    if (!this.tunnels(path)) return this.#plain(method, path, body, opts);
    for (let attempt = 0; ; attempt++) {
      const s = await this.#ensure();
      const ctr = ++s.ctr;
      const record = await sealRequest(s.keys, ctr, { m: method, p: path, b: body, h: opts.headers }, this.pad);
      const res = await this.transport(`${this.base}${this.callPath}`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream', [this.sessionHeader]: s.sid }, body: record });
      if (res.status === 200) {
        const buf = new Uint8Array(await res.arrayBuffer());
        let out;
        try { out = await openResponse(s.keys, ctr, buf); }
        catch { throw new VeilgateError(502, 'response did not decrypt — the connection may be tampered', 'decrypt'); }
        return { status: out.s, body: out.b, headers: out.h && typeof out.h === 'object' ? out.h : {} };
      }
      const code = (await res.json().catch(() => ({}))).error;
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
