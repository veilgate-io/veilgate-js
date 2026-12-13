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

const fail = (status, error, extra) => ({ error: { status, json: { error, ...extra } } });

/**
 * @typedef {object} VeilgateOptions
 * @property {boolean} [enabled=true]        false = the adapter does nothing: no endpoints, no protected paths
 * @property {string} [token]                shared access token (never sent; salts the key schedule)
 * @property {() => string | Promise<string>} [getToken]  instead of `token`, e.g. from a secret manager
 * @property {string} [basePath='/pq']       where /hello and /call live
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
 */
export class VeilgateEngine {
  /** @param {VeilgateOptions} o */
  constructor(o = {}) {
    this.enabled = o.enabled !== false;
    this.getToken = o.getToken || (() => o.token);
    if (this.enabled && !o.getToken && !o.token) throw new Error('veilgate: set `token` or `getToken` (or disable with enabled: false)');
    const base = (o.basePath ?? '/pq').replace(/\/+$/, '');
    this.helloPath = `${base}/hello`;
    this.callPath = `${base}/call`;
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
  }

  async locked(client) { return this.maxFailures > 0 && (await this.store.failures(client)) >= this.maxFailures; }

  /** POST {base}/hello. Returns { status, json }. */
  async hello(req, client) {
    if (await this.locked(client)) return { status: 429, json: { error: 'locked' } };
    const bad = { status: 400, json: { error: 'bad_request' } };
    if (!req || req.v !== VERSION || !Array.isArray(req.suites)) return bad;
    const offered = req.suites.map(String);
    // The client's most-preferred suite that meets our minimum level.
    const pick = offered.find((id) => this.allowed.includes(id));
    if (!pick) return { status: 426, json: { error: 'suite_required', suite: this.allowed[0] } };
    // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
    if (pick !== offered[0]) return { status: 426, json: { error: 'suite_required', suite: pick } };
    const suite = SUITES[pick];
    const pk = Buffer.from(String(req.pk ?? ''), 'base64');
    if (pk.length !== suite.publicKey) return bad;
    let enc;
    try { enc = suite.kem.encapsulate(new Uint8Array(pk)); } catch { return bad; }
    const ct = Buffer.from(enc.cipherText);
    const keys = deriveKeys(suite, Buffer.from(enc.sharedSecret), String(await this.getToken()), pk, ct);
    const sid = crypto.randomBytes(16).toString('base64url');
    await this.store.create(sid, { suite: suite.id, ...keys, authenticated: false }, this.pendingTtlMs);
    return { status: 200, json: { v: VERSION, suite: suite.id, sid, ct: ct.toString('base64') } };
  }

  /**
   * POST {base}/call. Opens the request record.
   * @returns {{ error: {status, json} } | { ctx, method, path, headers, body }}  `body` is the JSON value or undefined
   */
  async open(sid, record, client) {
    if (!sid || typeof sid !== 'string' || sid.length > 64) return fail(401, 'pq_session');
    if (await this.locked(client)) return fail(429, 'locked');
    if (record.length > this.maxBodySize + MIN_RECORD) return fail(413, 'too_large');
    const session = await this.store.find(sid);
    if (!session) return fail(401, 'pq_session');
    if (record.length < MIN_RECORD) return fail(400, 'bad_request');
    const counter = Number(record.readBigUInt64BE(0));
    let plain;
    try {
      plain = gcmOpen(session.c2s, counter, AAD_REQ, record.subarray(8));
    } catch {
      // Wrong token or tampering. A never-authenticated session is burned; count the failure.
      if (!session.authenticated) await this.store.delete(sid);
      await this.store.recordFailure(client, this.lockMs);
      return fail(401, 'unauthorized');
    }
    if (!(await this.store.acceptCounter(sid, counter, this.seenMax, this.sessionTtlMs))) return fail(409, 'pq_replay');
    const ctx = { sid, s2c: session.s2c, counter };
    let msg;
    try { msg = JSON.parse(plain.toString('utf8')); } catch { msg = null; }
    const method = String(msg?.m ?? 'GET').toUpperCase();
    const path = String(msg?.p ?? '');
    if (!msg || !METHODS.has(method) || !path.startsWith('/') || path.startsWith('//')) return { ctx, invalid: true };
    const headers = {};
    if (msg.h && typeof msg.h === 'object') {
      for (const [k, v] of Object.entries(msg.h)) {
        const name = k.toLowerCase();
        if (!HOP_HEADERS.has(name) && v !== null && typeof v !== 'object') headers[name] = String(v);
      }
    }
    return { ctx, method, path, headers, body: msg.b === null ? undefined : msg.b };
  }

  /** Seal the inner response {s, b} into one record bound to the request counter. */
  async seal(ctx, status, body) {
    const out = { s: status };
    if (body !== undefined && body !== null && body !== '') out.b = body;
    const n = await this.store.nextOutCounter(ctx.sid);
    if (!n) throw new Error('veilgate: session vanished while sealing');
    return Buffer.concat([ctrBytes(n), gcmSeal(ctx.s2c, n, Buffer.concat([AAD_RES, ctrBytes(ctx.counter)]), Buffer.from(JSON.stringify(out)))]);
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
