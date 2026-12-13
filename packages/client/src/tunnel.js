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
  VERSION, SUITES, DEFAULT_SUITES, deriveKeys, sealRequest, openResponse, toB64, fromB64, glob,
} from '@veilgate-io/core';

export class VeilgateError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

export class VeilgateTunnel {
  /**
   * @param {object} o
   * @param {string} [o.baseUrl='']      where /hello and /call live (e.g. '/pq' or 'https://gw/pq')
   * @param {() => string} o.getToken    returns the access token (never sent; salts the key schedule)
   * @param {string[]} [o.suites]        preferred cipher suites, best first
   * @param {typeof fetch} [o.transport] injectable fetch (tests / non-browser); defaults to global fetch
   * @param {string[]} [o.only]          tunnel only these paths (globs: '/auth/**' = any depth, single '*' = one segment);
   *                                     everything else goes out as an ordinary request. Default: tunnel all.
   * @param {string} [o.plainBaseUrl=''] where non-tunnelled paths are sent (prefix for the plain request)
   * @param {boolean} [o.enabled=true]   false = no tunnel at all: every call goes out as an ordinary request with the
   *                                     same return shape. Lets one code path serve environments with and without Veilgate.
   */
  constructor({ baseUrl = '', getToken, suites = DEFAULT_SUITES, transport, only, plainBaseUrl = '', enabled = true } = {}) {
    this.enabled = enabled !== false;
    if (this.enabled && typeof getToken !== 'function') throw new Error('getToken() is required');
    this.base = baseUrl.replace(/\/$/, '');
    this.getToken = getToken;
    this.suites = suites.filter((s) => SUITES[s]);
    if (!this.suites.length) throw new Error('no known cipher suites');
    this.transport = transport || ((...a) => globalThis.fetch(...a));
    this.only = only && only.length ? only.map(glob) : null;
    this.plainBase = plainBaseUrl.replace(/\/$/, '');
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
    return { status: res.status, body: out };
  }

  /** Forget the keys (logout, wrong token, server restart). */
  reset() { this.session = null; this.pending = null; }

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
    const suite = SUITES[preference[0]];
    const token = this.getToken();
    const kp = suite.kem.keygen();
    const pk = new Uint8Array(kp.publicKey);
    const res = await this.transport(`${this.base}/hello`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ v: VERSION, suites: preference, pk: toB64(pk) }),
    });
    const json = await res.json().catch(() => ({}));
    if (res.status === 426) {
      // Only move to a suite this client was configured to allow — never silently change policy.
      if (!json.suite || !this.suites.includes(json.suite)) {
        throw new VeilgateError(426, `server requires suite ${json.suite || '?'}, which this client does not allow`, 'suite_required');
      }
      // Retry with the requested suite first, keeping the rest as fallbacks.
      const reordered = [json.suite, ...preference.filter((s) => s !== json.suite)];
      return this.#handshake(reordered, depth + 1);
    }
    if (res.status === 429) throw new VeilgateError(429, 'locked out after too many failed logins', 'locked');
    if (!res.ok || !json.sid || !json.ct || !SUITES[json.suite]) throw new VeilgateError(res.status, json.error || `handshake failed (${res.status})`, 'handshake');
    const chosen = SUITES[json.suite];
    const ct = fromB64(json.ct);
    if (ct.length !== chosen.cipherText) throw new VeilgateError(400, 'bad ciphertext length', 'handshake');
    const shared = chosen.kem.decapsulate(ct, kp.secretKey);
    const keys = await deriveKeys(chosen, new Uint8Array(shared), token, pk, ct);
    this.session = { sid: json.sid, suite: chosen, keys, ctr: 0, since: Date.now() };
    return this.session;
  }

  /**
   * One tunnelled call. Returns { status, body }. Throws VeilgateError on tunnel-level failures.
   * `body` is any JSON value (sent as-is inside the record, SPEC.md §5); `opts.headers` are request
   * headers that travel inside the tunnel (e.g. Authorization) and are restored by the gateway.
   */
  async call(method, path, body, opts = {}) {
    if (!this.tunnels(path)) return this.#plain(method, path, body, opts);
    for (let attempt = 0; ; attempt++) {
      const s = await this.#ensure();
      const ctr = ++s.ctr;
      const record = await sealRequest(s.keys, ctr, { m: method, p: path, b: body, h: opts.headers });
      const res = await this.transport(`${this.base}/call`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'X-PQ-Session': s.sid }, body: record });
      if (res.status === 200) {
        const buf = new Uint8Array(await res.arrayBuffer());
        let out;
        try { out = await openResponse(s.keys, ctr, buf); }
        catch { throw new VeilgateError(502, 'response did not decrypt — the connection may be tampered', 'decrypt'); }
        return { status: out.s, body: out.b };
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
