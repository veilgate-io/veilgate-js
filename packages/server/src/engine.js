// The server half of the Veilgate protocol, independent of any web framework.
// hello() answers the handshake; open() turns a request record back into a request; seal() turns
// the response into a record. The adapters (Node/Express, Fastify, NestJS) only move bytes around.
import crypto from 'node:crypto';
import { SUITES, suiteByLevel, VERSION, pathMatcher } from '@veilgate-io/core';
import { MemorySessionStore } from './store.js';

const TAG = 16;
export const MIN_RECORD = 8 + TAG;
export const MAX_HELLO_BYTES = 16 * 1024;
export const SESSION_HEADER = 'x-pq-session';
/** Default handshake JSON field names. The `fields` option renames these on the wire only. */
export const DEFAULT_FIELDS = { v: 'v', suites: 'suites', pk: 'pk', suite: 'suite', sid: 'sid', ct: 'ct' };
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
/** Headers a tunnelled request may not set: they describe the outer hop, not the inner request. */
export const HOP_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'accept-encoding', SESSION_HEADER]);

const sha256 = (...parts) => { const h = crypto.createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const nonce = (ctr) => { const n = Buffer.alloc(12); n.writeBigUInt64BE(BigInt(ctr), 4); return n; };
const ctrBytes = (ctr) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(ctr)); return b; };
const AAD_REQ = Buffer.from('req');
const AAD_RES = Buffer.from('res');

function deriveKeys(suite, shared, token, pk, ct) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', shared, sha256(Buffer.from(token)), Buffer.concat([Buffer.from(suite.label), sha256(pk, ct)]), 96));
  return { c2s: okm.subarray(0, 32), s2c: okm.subarray(32, 64), chan: okm.subarray(64, 96) };
}
function gcmSeal(key, ctr, aad, plain) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce(ctr));
  c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function gcmOpen(key, ctr, aad, data) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce(ctr));
  d.setAAD(aad);
  d.setAuthTag(data.subarray(data.length - TAG));
  return Buffer.concat([d.update(data.subarray(0, data.length - TAG)), d.final()]);
}

/** Response headers that describe the inner hop: neither carried in the record nor copied outside. */
const INNER_HOP_HEADERS = new Set(['content-length', 'transfer-encoding', 'content-encoding', 'connection', 'keep-alive', 'trailer']);
function padJson(bytes, block) {
  if (!(block > 1) || bytes.length % block === 0) return bytes;
  const out = Buffer.alloc(Math.ceil(bytes.length / block) * block, 0x20);
  bytes.copy(out);
  return out;
}

const fail = (status, error, extra) => ({ error: { status, json: { error, ...extra } } });

/**
 * @typedef {object} VeilgateOptions
 * @property {boolean} [enabled=true]        false = the adapter does nothing: no endpoints, no protected paths
 * @property {string} [token]                shared access token (never sent; salts the key schedule)
 * @property {() => string | Promise<string>} [getToken]  instead of `token`, e.g. from a secret manager
 * @property {string[] | (() => string[] | Promise<string[]>)} [previousTokens]  tokens that are still accepted while
 *                                           clients move to the current one (token rotation); newest first
 * @property {string} [basePath='/pq']       where the open and call endpoints live
 * @property {string} [openPath='/open']     plaintext handshake segment appended to basePath
 * @property {string} [callPath='/call']     encrypted-record segment appended to basePath
 * @property {string} [sessionHeader='X-PQ-Session']  header carrying the session id (compared case-insensitively)
 * @property {Partial<typeof DEFAULT_FIELDS>} [fields]  rename handshake JSON fields (plaintext /open and 426 body only)
 * @property {3|5} [minLevel=3]              minimum NIST level a client must negotiate
 * @property {string[]} [protectedPaths]     patterns reachable only through the tunnel ('/auth/**')
 * @property {object} [store]                session store (default: in memory)
 * @property {number} [sessionTtlMs]         idle lifetime of an authenticated session (24 h)
 * @property {number} [pendingTtlMs]         lifetime of a session with no valid record yet (60 s)
 * @property {number} [seenMax=1024]         replay window, counters remembered per session
 * @property {number} [maxBodySize=1048576]  largest tunnelled request body, bytes
 * @property {{maxFailures?: number, durationMs?: number}} [lockout]  failed records per client address before 429
 * @property {{allowedOrigins?: string[], allowCredentials?: boolean}} [cors]
 * @property {(req) => string} [clientKey]   how to identify a client for the lockout (default: socket address)
 * @property {{max?: number, windowMs?: number}} [handshakeLimit]  handshakes answered per client (120 per minute); `max: 0` = no limit
 * @property {number} [pad=256]              pad response records to a multiple of this many bytes; 0 = no padding
 * @property {string[]} [outerHeaders=['set-cookie']]  response headers of the application that stay on the outer
 *                                           response instead of travelling inside the record
 * @property {string} [wsPath='/ws']         WebSocket segment appended to basePath (see attachWebSocket)
 */
export class VeilgateEngine {
  /** @param {VeilgateOptions} o */
  constructor(o = {}) {
    this.enabled = o.enabled !== false;
    this.getToken = o.getToken || (() => o.token);
    if (this.enabled && !o.getToken && !o.token) throw new Error('veilgate: set `token` or `getToken` (or disable with enabled: false)');
    const base = (o.basePath ?? '/pq').replace(/\/+$/, '');
    // Plaintext endpoint naming. These change only how the handshake looks on the wire; the crypto,
    // the encrypted records and the error codes are unchanged. Client and server must be configured alike.
    this.openPath = `${base}${o.openPath ?? '/open'}`;
    this.callPath = `${base}${o.callPath ?? '/call'}`;
    this.wsPath = `${base}${o.wsPath ?? '/ws'}`;
    const sessionHeaderName = o.sessionHeader ?? 'X-PQ-Session';
    this.sessionHeader = sessionHeaderName.toLowerCase();
    this.fields = { ...DEFAULT_FIELDS, ...(o.fields || {}) };
    this.preflightHeaders = {
      'Access-Control-Allow-Methods': 'POST',
      'Access-Control-Allow-Headers': `Content-Type, ${sessionHeaderName}`,
      'Access-Control-Max-Age': '600',
    };
    this.minLevel = o.minLevel ?? 3;
    this.allowed = suiteByLevel(this.minLevel).map((s) => s.id);
    if (!this.allowed.length) throw new Error(`veilgate: minLevel ${this.minLevel} excludes every suite (use 3 or 5)`);
    this.isProtected = pathMatcher(o.protectedPaths);
    this.store = o.store || new MemorySessionStore();
    this.sessionTtlMs = o.sessionTtlMs ?? 24 * 3600_000;
    this.pendingTtlMs = o.pendingTtlMs ?? 60_000;
    this.seenMax = o.seenMax ?? 1024;
    this.maxBodySize = o.maxBodySize ?? 1024 * 1024;
    this.maxFailures = o.lockout?.maxFailures ?? 10;
    this.lockMs = o.lockout?.durationMs ?? 15 * 60_000;
    this.cors = { allowedOrigins: o.cors?.allowedOrigins ?? [], allowCredentials: !!o.cors?.allowCredentials };
    this.clientKey = o.clientKey;
    const previous = o.previousTokens;
    this.getPreviousTokens = typeof previous === 'function' ? previous : () => previous ?? [];
    this.rotating = typeof previous === 'function' || (Array.isArray(previous) && previous.length > 0);
    this.handshakeMax = o.handshakeLimit?.max ?? 120;
    this.handshakeWindowMs = o.handshakeLimit?.windowMs ?? 60_000;
    this.handshakes = new Map();   // client -> { count, resetAt }
    this.pad = o.pad ?? 256;
    this.outerHeaders = new Set((o.outerHeaders ?? ['set-cookie']).map((h) => h.toLowerCase()));
  }

  // One handshake costs a KEM operation and a stored session, and needs no token: bound it per client.
  #handshakeAllowed(client) {
    if (!(this.handshakeMax > 0)) return true;
    const now = Date.now();
    let e = this.handshakes.get(client);
    if (!e || e.resetAt <= now) {
      if (this.handshakes.size >= 10_000) for (const [k, v] of this.handshakes) if (v.resetAt <= now) this.handshakes.delete(k);
      if (this.handshakes.size >= 100_000) this.handshakes.clear();
      this.handshakes.set(client, e = { count: 0, resetAt: now + this.handshakeWindowMs });
    }
    return ++e.count <= this.handshakeMax;
  }

  /** Store key of the session derived from the n-th previous token (n = 0: the current token). */
  static #sessionKey(sid, n) { return n === 0 ? sid : `${sid}~${n}`; }

  /**
   * The key sets a record of this session may be sealed with: `[{ key, session }]`, the current
   * token's first. More than one only while a token rotation is in progress. `null` = no session.
   */
  async findSession(sid) {
    if (!sid || typeof sid !== 'string' || sid.length > 64) return null;
    const found = [];
    for (let n = 0; n <= (this.rotating ? 4 : 0); n++) {
      const key = VeilgateEngine.#sessionKey(sid, n);
      const session = await this.store.find(key);
      if (session) found.push({ key, session });
    }
    return found.length ? found : null;
  }

  async locked(client) { return this.maxFailures > 0 && (await this.store.failures(client)) >= this.maxFailures; }

  /** POST {base}{openPath}. Returns { status, json }. */
  async hello(req, client) {
    const f = this.fields;
    if (await this.locked(client)) return { status: 429, json: { error: 'locked' } };
    if (!this.#handshakeAllowed(client)) return { status: 429, json: { error: 'rate_limited' } };
    const bad = { status: 400, json: { error: 'bad_request' } };
    if (!req || req[f.v] !== VERSION || !Array.isArray(req[f.suites])) return bad;
    const offered = req[f.suites].map(String);
    // The client's most-preferred suite that meets our minimum level.
    const pick = offered.find((id) => this.allowed.includes(id));
    if (!pick) return { status: 426, json: { error: 'suite_required', [f.suite]: this.allowed[0] } };
    // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
    if (pick !== offered[0]) return { status: 426, json: { error: 'suite_required', [f.suite]: pick } };
    const suite = SUITES[pick];
    const pk = Buffer.from(String(req[f.pk] ?? ''), 'base64');
    if (pk.length !== suite.publicKey) return bad;
    let enc;
    try { enc = suite.kem.encapsulate(new Uint8Array(pk)); } catch { return bad; }
    const ct = Buffer.from(enc.cipherText);
    const shared = Buffer.from(enc.sharedSecret);
    const sid = crypto.randomBytes(16).toString('base64url');
    // One key set per accepted token: the client's first record shows which token it holds.
    const tokens = [String(await this.getToken())];
    if (this.rotating) for (const t of (await this.getPreviousTokens()) ?? []) if (tokens.length < 5 && !tokens.includes(String(t))) tokens.push(String(t));
    for (let n = 0; n < tokens.length; n++) {
      await this.store.create(VeilgateEngine.#sessionKey(sid, n), { suite: suite.id, ...deriveKeys(suite, shared, tokens[n], pk, ct), authenticated: false }, this.pendingTtlMs);
    }
    return { status: 200, json: { [f.v]: VERSION, [f.suite]: suite.id, [f.sid]: sid, [f.ct]: ct.toString('base64') } };
  }

  /**
   * POST {base}{callPath}. Opens the request record.
   * @returns {{ error: {status, json} } | { ctx, method, path, headers, body }}  `body` is the JSON value or undefined
   */
  async open(sid, record, client) {
    if (!sid || typeof sid !== 'string' || sid.length > 64) return fail(401, 'pq_session');
    if (await this.locked(client)) return fail(429, 'locked');
    if (record.length > this.maxBodySize + MIN_RECORD) return fail(413, 'too_large');
    const found = await this.findSession(sid);
    if (!found) return fail(401, 'pq_session');
    if (record.length < MIN_RECORD) return fail(400, 'bad_request');
    const counter = Number(record.readBigUInt64BE(0));
    let plain, used;
    for (const candidate of found) {
      try { plain = gcmOpen(candidate.session.c2s, counter, AAD_REQ, record.subarray(8)); used = candidate; break; } catch { /* next key set */ }
    }
    if (!used) {
      // Wrong token or tampering. Never-authenticated sessions are burned; count the failure.
      for (const { key, session } of found) if (!session.authenticated) await this.store.delete(key);
      await this.store.recordFailure(client, this.lockMs);
      return fail(401, 'unauthorized');
    }
    // The client has shown which token it holds: the key sets of the other tokens are no longer needed.
    for (const { key } of found) if (key !== used.key) await this.store.delete(key);
    if (!(await this.store.acceptCounter(used.key, counter, this.seenMax, this.sessionTtlMs))) return fail(409, 'pq_replay');
    const ctx = { sid: used.key, s2c: used.session.s2c, counter };
    let msg;
    try { msg = JSON.parse(plain.toString('utf8')); } catch { msg = null; }
    const method = String(msg?.m ?? 'GET').toUpperCase();
    const path = String(msg?.p ?? '');
    if (!msg || !METHODS.has(method) || !path.startsWith('/') || path.startsWith('//')) return { ctx, invalid: true };
    const headers = {};
    if (msg.h && typeof msg.h === 'object') {
      for (const [k, v] of Object.entries(msg.h)) {
        const name = k.toLowerCase();
        if (!HOP_HEADERS.has(name) && name !== this.sessionHeader && v !== null && typeof v !== 'object') headers[name] = String(v);
      }
    }
    return { ctx, method, path, headers, body: msg.b === null ? undefined : msg.b };
  }

  /** Seal the inner response {s, b, h} into one record bound to the request counter. */
  async seal(ctx, status, body, headers) {
    const out = { s: status };
    if (body !== undefined && body !== null && body !== '') out.b = body;
    if (headers) for (const _ in headers) { out.h = headers; break; }
    const n = await this.store.nextOutCounter(ctx.sid);
    if (!n) throw new Error('veilgate: session vanished while sealing');
    const plain = padJson(Buffer.from(JSON.stringify(out)), this.pad);
    return Buffer.concat([ctrBytes(n), gcmSeal(ctx.s2c, n, Buffer.concat([AAD_RES, ctrBytes(ctx.counter)]), plain)]);
  }

  /**
   * Sort the application's response headers: `inner` travel inside the record, `outer` stay on the
   * outer response (the `outerHeaders` option, and CORS headers, which only work there). Headers
   * that describe the inner hop are dropped.
   * @param {Record<string, string | number | string[] | undefined>} headers
   */
  splitHeaders(headers) {
    const inner = {}, outer = {};
    for (const [k, v] of Object.entries(headers || {})) {
      const name = k.toLowerCase();
      if (v === undefined || v === null || INNER_HOP_HEADERS.has(name)) continue;
      if (this.outerHeaders.has(name) || name === 'vary' || name.startsWith('access-control-')) outer[name] = v;
      else inner[name] = Array.isArray(v) ? v.map(String) : String(v);
    }
    return { inner, outer };
  }

  /** JSON bodies travel as JSON; anything else as a string. */
  static bodyValue(bytes) {
    if (!bytes || !bytes.length) return undefined;
    const text = bytes.toString('utf8');
    try { return JSON.parse(text); } catch { return text; }
  }

  /** CORS headers for the tunnel endpoints, or {} when the origin is not allowed. */
  corsHeaders(origin) {
    const { allowedOrigins, allowCredentials } = this.cors;
    if (!origin || !allowedOrigins.length) return {};
    const any = allowedOrigins.includes('*');
    if (!any && !allowedOrigins.includes(origin)) return {};
    const h = { 'Access-Control-Allow-Origin': any && !allowCredentials ? '*' : origin, Vary: 'Origin' };
    if (allowCredentials) h['Access-Control-Allow-Credentials'] = 'true';
    return h;
  }
}

export const PREFLIGHT_HEADERS = {
  'Access-Control-Allow-Methods': 'POST',
  'Access-Control-Allow-Headers': 'Content-Type, X-PQ-Session',
  'Access-Control-Max-Age': '600',
};
