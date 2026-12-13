// The server half of the Veilgate protocol, independent of any web framework.
// hello() answers the handshake; open() turns a request record back into a request; seal() turns
// the response into a record. The adapters (Node/Express, Fastify, NestJS) only move bytes around.
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { isUtf8 } from 'node:buffer';
import { SUITES, suiteByLevel, VERSION, pathMatcher } from '@veilgate-io/core';
import { MemorySessionStore } from './store.js';

const TAG = 16;
export const MIN_RECORD = 8 + TAG;
export const MAX_HELLO_BYTES = 16 * 1024;
/** Bytes of a session id in front of a record, when no session header is configured. */
export const SID_BYTES = 16;
const ENVELOPE_NONCE = 12;
/** Responses shorter than this are not worth compressing. */
const COMPRESS_MIN = 1024;
/** Default handshake JSON field names. The `fields` option renames these on the wire only. */
export const DEFAULT_FIELDS = { v: 'v', suites: 'suites', pk: 'pk', suite: 'suite', sid: 'sid', ct: 'ct' };
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
/** Headers a tunnelled request may not set: they describe the outer hop, not the inner request. */
export const HOP_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'accept-encoding']);

const sha256 = (...parts) => { const h = crypto.createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const nonce = (ctr) => { const n = Buffer.alloc(12); n.writeBigUInt64BE(BigInt(ctr), 4); return n; };
const ctrBytes = (ctr) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(ctr)); return b; };
const AAD_REQ = Buffer.from('req');
const AAD_RES = Buffer.from('res');

function deriveKeys(suite, shared, token, pk, ct) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', shared, sha256(Buffer.from(token)), Buffer.concat([Buffer.from(suite.label), sha256(pk, ct)]), 96));
  return { c2s: okm.subarray(0, 32), s2c: okm.subarray(32, 64), chan: okm.subarray(64, 96) };
}
const AAD_OPEN = Buffer.from('open');
const AAD_OPENED = Buffer.from('opened');
/** The two keys of the handshake envelope, from the token alone (SPEC.md §4). */
function deriveOpenKeys(token) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', sha256(Buffer.from(token)), Buffer.from('veilgate v2 open'), Buffer.from('keys'), 64));
  return { c2s: okm.subarray(0, 32), s2c: okm.subarray(32, 64) };
}
function envelopeSeal(key, aad, plain) {
  const iv = crypto.randomBytes(ENVELOPE_NONCE);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(aad);
  return Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]);
}
function envelopeOpen(key, aad, buf) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(0, ENVELOPE_NONCE));
  d.setAAD(aad);
  d.setAuthTag(buf.subarray(buf.length - TAG));
  return Buffer.concat([d.update(buf.subarray(ENVELOPE_NONCE, buf.length - TAG)), d.final()]);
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
 * @property {string} [sessionHeader='']      header carrying the session id; by default there is none and the session
 *                                           id is the first 16 bytes of the request body
 * @property {boolean} [errorCodes=true]     false = the tunnel endpoints answer errors with a status and no body
 * @property {boolean} [inheritHeaders=true] false = the restored request has only `Host` and the headers sent inside
 *                                           the record; cookies and other headers of the outer request are dropped
 * @property {string[]} [compress]           patterns of paths whose responses are compressed before they are sealed.
 *                                           Not for responses that mix a secret with input an attacker controls.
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
    const sessionHeaderName = o.sessionHeader ?? '';
    this.sessionHeader = sessionHeaderName.toLowerCase();
    this.errorCodes = o.errorCodes !== false;
    this.inheritHeaders = o.inheritHeaders !== false;
    this.compressible = pathMatcher(o.compress);
    this.openKeys = new Map();   // token -> envelope keys
    this.fields = { ...DEFAULT_FIELDS, ...(o.fields || {}) };
    this.preflightHeaders = {
      'Access-Control-Allow-Methods': 'POST',
      'Access-Control-Allow-Headers': sessionHeaderName ? `Content-Type, ${sessionHeaderName}` : 'Content-Type',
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

  /** Body of a plaintext error answer: `{ error }`, or null when error codes are switched off. */
  errorBody(code) { return this.errorCodes ? { error: code } : null; }
  #fail(status, code) { return { error: { status, json: this.errorBody(code) } }; }

  #envelopeKeys(token) {
    let keys = this.openKeys.get(token);
    if (!keys) {
      if (this.openKeys.size >= 16) this.openKeys.clear();
      this.openKeys.set(token, keys = deriveOpenKeys(token));
    }
    return keys;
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

  /**
   * The key set of this session, as `[{ key, session }]`; `null` = no session. One entry: the
   * handshake envelope has already settled which token the client holds, so one store lookup.
   */
  async findSession(sid) {
    if (!sid || typeof sid !== 'string' || sid.length > 64) return null;
    const session = await this.store.find(sid);
    return session ? [{ key: sid, session }] : null;
  }

  async locked(client) { return this.maxFailures > 0 && (await this.store.failures(client)) >= this.maxFailures; }

  /**
   * POST {base}{openPath}. `raw` is the sealed handshake request (SPEC.md §4).
   * Returns { status, bytes } (a sealed reply) or { status, json } (an error; json may be null).
   */
  async hello(raw, client) {
    const f = this.fields;
    if (await this.locked(client)) return { status: 429, json: this.errorBody('locked') };
    if (!this.#handshakeAllowed(client)) return { status: 429, json: this.errorBody('rate_limited') };
    const bad = { status: 400, json: this.errorBody('bad_request') };
    if (!Buffer.isBuffer(raw) || raw.length < ENVELOPE_NONCE + TAG) return bad;
    // The envelope opens only with a token this server accepts; which one tells us the client's token.
    const tokens = [String(await this.getToken())];
    if (this.rotating) for (const t of (await this.getPreviousTokens()) ?? []) if (tokens.length < 5 && !tokens.includes(String(t))) tokens.push(String(t));
    let token, envelope, req;
    for (const t of tokens) {
      try { req = envelopeOpen(this.#envelopeKeys(t).c2s, AAD_OPEN, raw); token = t; envelope = this.#envelopeKeys(t); break; } catch { /* next token */ }
    }
    if (!token) {
      await this.store.recordFailure(client, this.lockMs);
      return { status: 401, json: this.errorBody('unauthorized') };
    }
    const reply = (status, json) => ({ status, bytes: envelopeSeal(envelope.s2c, Buffer.concat([AAD_OPENED, raw.subarray(0, ENVELOPE_NONCE)]), padJson(Buffer.from(JSON.stringify(json)), this.pad)) });
    try { req = JSON.parse(req.toString('utf8')); } catch { return bad; }
    if (!req || typeof req !== 'object' || req[f.v] !== VERSION || !Array.isArray(req[f.suites])) return bad;
    const offered = req[f.suites].map(String);
    // The client's most-preferred suite that meets our minimum level.
    const pick = offered.find((id) => this.allowed.includes(id));
    if (!pick) return reply(426, { error: 'suite_required', [f.suite]: this.allowed[0] });
    // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
    if (pick !== offered[0]) return reply(426, { error: 'suite_required', [f.suite]: pick });
    const suite = SUITES[pick];
    const pk = Buffer.from(String(req[f.pk] ?? ''), 'base64');
    if (pk.length !== suite.publicKey) return bad;
    let enc;
    try { enc = suite.kem.encapsulate(new Uint8Array(pk)); } catch { return bad; }
    const ct = Buffer.from(enc.cipherText);
    const shared = Buffer.from(enc.sharedSecret);
    const sid = crypto.randomBytes(16).toString('base64url');
    await this.store.create(sid, { suite: suite.id, ...deriveKeys(suite, shared, token, pk, ct), authenticated: false }, this.pendingTtlMs);
    return reply(200, { [f.v]: VERSION, [f.suite]: suite.id, [f.sid]: sid, [f.ct]: ct.toString('base64') });
  }

  /**
   * POST {base}{callPath}. Opens the request record. `sid` is the value of the session header; when
   * no session header is configured, the session id is the first 16 bytes of `record`.
   * @returns {{ error: {status, json} } | { ctx, method, path, headers, body }}  `body` is the JSON value or undefined
   */
  async open(sid, record, client) {
    if (!this.sessionHeader) {
      if (record.length > this.maxBodySize + MIN_RECORD + SID_BYTES) return this.#fail(413, 'too_large');
      sid = record.length >= SID_BYTES ? record.subarray(0, SID_BYTES).toString('base64url') : '';
      record = record.subarray(SID_BYTES);
    }
    if (!sid || typeof sid !== 'string' || sid.length > 64) return this.#fail(401, 'pq_session');
    if (await this.locked(client)) return this.#fail(429, 'locked');
    if (record.length > this.maxBodySize + MIN_RECORD) return this.#fail(413, 'too_large');
    const found = await this.findSession(sid);
    if (!found) return this.#fail(401, 'pq_session');
    if (record.length < MIN_RECORD) return this.#fail(400, 'bad_request');
    const counter = Number(record.readBigUInt64BE(0));
    let plain, used;
    for (const candidate of found) {
      try { plain = gcmOpen(candidate.session.c2s, counter, AAD_REQ, record.subarray(8)); used = candidate; break; } catch { /* next key set */ }
    }
    if (!used) {
      // Wrong token or tampering. Never-authenticated sessions are burned; count the failure.
      for (const { key, session } of found) if (!session.authenticated) await this.store.delete(key);
      await this.store.recordFailure(client, this.lockMs);
      return this.#fail(401, 'unauthorized');
    }
    // The client has shown which token it holds: the key sets of the other tokens are no longer needed.
    for (const { key } of found) if (key !== used.key) await this.store.delete(key);
    if (!(await this.store.acceptCounter(used.key, counter, this.seenMax, this.sessionTtlMs))) return this.#fail(409, 'pq_replay');
    const ctx = { sid: used.key, s2c: used.session.s2c, counter, compress: false };
    let msg, raw;
    try {
      if (plain[0] === 1) {
        // A framed message: 0x01 ‖ headLength(4) ‖ bodyLength(4) ‖ head JSON ‖ raw body.
        const headLength = plain.readUInt32BE(1), bodyLength = plain.readUInt32BE(5);
        if (9 + headLength + bodyLength > plain.length) throw new Error('bad frame');
        msg = JSON.parse(plain.toString('utf8', 9, 9 + headLength));
        raw = plain.subarray(9 + headLength, 9 + headLength + bodyLength);
      } else {
        msg = JSON.parse(plain.toString('utf8'));
      }
    } catch { msg = null; }
    if (msg === null || typeof msg !== 'object') msg = null;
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
    // The client can read a compressed response (z) and this path is declared compressible.
    ctx.compress = msg.z === 1 && this.compressible(path);
    // `raw`: the body as bytes (a file, a form), instead of the JSON value `body`.
    return { ctx, method, path, headers, body: raw || msg.b === null ? undefined : msg.b, raw };
  }

  /** Seal the inner response {s, b, h} into one record bound to the request counter. */
  async seal(ctx, status, body, headers) {
    const out = { s: status };
    // A body of bytes travels raw, behind the JSON head; anything else is a JSON value.
    const raw = body instanceof Uint8Array ? body : undefined;
    if (!raw && body !== undefined && body !== null && body !== '') out.b = body;
    if (headers) for (const _ in headers) { out.h = headers; break; }
    const n = await this.store.nextOutCounter(ctx.sid);
    if (!n) throw new Error('veilgate: session vanished while sealing');
    let plain = Buffer.from(JSON.stringify(out));
    if (raw?.length) {
      const head = Buffer.alloc(9);
      head[0] = 1;
      head.writeUInt32BE(plain.length, 1);
      head.writeUInt32BE(raw.length, 5);
      plain = Buffer.concat([head, plain, raw]);
    }
    if (ctx.compress && plain.length >= COMPRESS_MIN) {
      // 0x00 ‖ length(4) ‖ raw DEFLATE. A JSON text never starts with 0x00, so the receiver can tell.
      const deflated = zlib.deflateRawSync(plain);
      if (deflated.length + 5 < plain.length) {
        const head = Buffer.alloc(5);
        head.writeUInt32BE(deflated.length, 1);
        plain = Buffer.concat([head, deflated]);
      }
    }
    plain = padJson(plain, this.pad);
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

  /**
   * How a response body travels: JSON as its value, text as a string, anything else (an image, a
   * download) as the bytes themselves. Decided by the Content-Type; without one, by the content.
   */
  static bodyValue(bytes, contentType) {
    if (!bytes || !bytes.length) return undefined;
    const type = String(Array.isArray(contentType) ? contentType[0] : contentType ?? '').toLowerCase();
    const json = !type || type.includes('json');
    const text = json || /^text\/|xml|javascript|x-www-form-urlencoded/.test(type);
    if (!text || !isUtf8(bytes)) return bytes;
    const string = bytes.toString('utf8');
    if (!json) return string;
    try { return JSON.parse(string); } catch { return string; }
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
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '600',
};
