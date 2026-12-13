// Veilgate protocol v2 — crypto core shared by browser (WebCrypto) and Node (node:crypto).
// Suites, key schedule and AES-256-GCM records, per SPEC.md. No DOM, no network: pure functions.
import { ml_kem768_x25519, ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';

export const VERSION = 2;
export const TAG = 16;

// Cipher suites. `kem` is a noble preset; everything else is fixed by SPEC.md §1.
export const SUITES = {
  'hybrid-768': { id: 'hybrid-768', kem: ml_kem768_x25519, level: 3, label: 'veilgate v2 hybrid-768', publicKey: 1216, cipherText: 1120 },
  'hybrid-1024': { id: 'hybrid-1024', kem: ml_kem1024_p384, level: 5, label: 'veilgate v2 hybrid-1024', publicKey: 1665, cipherText: 1665 },
};
export const DEFAULT_SUITES = ['hybrid-768', 'hybrid-1024'];
export const suiteByLevel = (minLevel) => Object.values(SUITES).filter((s) => s.level >= minLevel).sort((a, b) => a.level - b.level);

// --- byte helpers (work the same in browser and Node) ---
const te = new TextEncoder();
const td = new TextDecoder();
export const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
export const toB64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
export const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
export const fromB64url = (s) => fromB64(String(s).replace(/-/g, '+').replace(/_/g, '/'));
export const toB64url = (u8) => toB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const ctrBytes = (ctr) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(ctr)); return b; };
export const nonce = (ctr) => concat(new Uint8Array(4), ctrBytes(ctr));
export const utf8 = (s) => te.encode(s);
export const fromUtf8 = (u8) => td.decode(u8);

// --- WebCrypto (browser) or node:webcrypto; both expose crypto.subtle ---
// The functions are taken once, when this module loads: code that replaces crypto.subtle.encrypt
// (or getRandomValues) later, to read keys or plaintext, does not reach the tunnel.
const pinned = (() => {
  const c = globalThis.crypto;
  const s = c?.subtle;
  if (!s) return null;
  const take = (name) => s[name].bind(s);
  return { digest: take('digest'), importKey: take('importKey'), deriveBits: take('deriveBits'), encrypt: take('encrypt'), decrypt: take('decrypt'), random: c.getRandomValues.bind(c) };
})();
function subtle() {
  if (pinned) return pinned;
  const c = globalThis.crypto;
  const s = c?.subtle;
  if (!s) throw new Error('WebCrypto unavailable: serve over HTTPS or localhost (a secure context)');
  return { digest: s.digest.bind(s), importKey: s.importKey.bind(s), deriveBits: s.deriveBits.bind(s), encrypt: s.encrypt.bind(s), decrypt: s.decrypt.bind(s), random: c.getRandomValues.bind(c) };
}
export const randomBytes = (n) => subtle().random(new Uint8Array(n));
export const sha256 = async (u8) => new Uint8Array(await subtle().digest('SHA-256', u8));
const importHkdf = (ikm) => subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
export const hkdf = async (ikm, salt, info, bytes) => new Uint8Array(await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, await importHkdf(ikm), bytes * 8));
export const aesKey = (raw) => subtle().importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const gcm = (iv, aad) => ({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG * 8 });
export const seal = async (key, ctr, aad, plain) => new Uint8Array(await subtle().encrypt(gcm(nonce(ctr), aad), key, plain));
export const openRaw = async (key, ctr, aad, data) => new Uint8Array(await subtle().decrypt(gcm(nonce(ctr), aad), key, data));

// --- the handshake envelope (SPEC.md §4): both handshake messages are sealed with keys of the token ---
export const ENVELOPE_NONCE = 12;
export const AAD_OPEN = utf8('open');
export const AAD_OPENED = utf8('opened');
/** The two envelope keys, derived from the token alone. */
export async function openKeys(token) {
  const okm = await hkdf(await sha256(utf8(token)), utf8('veilgate v2 open'), utf8('keys'), 64);
  return { c2s: await aesKey(okm.subarray(0, 32)), s2c: await aesKey(okm.subarray(32, 64)) };
}
/** nonce(12, random) ‖ GCM(plain) */
export async function sealEnvelope(key, aad, plain) {
  const iv = randomBytes(ENVELOPE_NONCE);
  return concat(iv, new Uint8Array(await subtle().encrypt(gcm(iv, aad), key, plain)));
}
export async function openEnvelope(key, aad, buf) {
  if (buf.length < ENVELOPE_NONCE + TAG) throw new Error('envelope too short');
  return new Uint8Array(await subtle().decrypt(gcm(buf.subarray(0, ENVELOPE_NONCE), aad), key, buf.subarray(ENVELOPE_NONCE)));
}

// --- compressed responses (SPEC.md §5.1): 0x00 ‖ length(4) ‖ raw DEFLATE ‖ padding ---
export const canInflate = typeof DecompressionStream === 'function';
export async function inflateRaw(u8) {
  const stream = new Blob([u8]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Derive c2s / s2c / chan (32 B each) from the shared secret, token and transcript. See SPEC.md §2. */
export async function deriveKeys(suite, sharedSecret, token, pk, ct) {
  const salt = await sha256(utf8(token));
  const info = concat(utf8(suite.label), await sha256(concat(pk, ct)));
  const okm = await hkdf(sharedSecret, salt, info, 96);
  return { c2s: await aesKey(okm.subarray(0, 32)), s2c: await aesKey(okm.subarray(32, 64)), chan: okm.slice(64, 96) };
}

export const AAD_REQ = utf8('req');
export const AAD_RES = utf8('res');

/** Default padding block: a record's plaintext is padded to a multiple of this many bytes. */
export const DEFAULT_PAD = 256;
/**
 * Pad a JSON text with trailing spaces to a multiple of `block` bytes, so the length of a record
 * shows only which block its message falls in. Trailing whitespace is part of a JSON text
 * (RFC 8259 §2), so every receiver parses the padded text as before. `block` ≤ 1 disables padding.
 */
export function padJson(bytes, block = DEFAULT_PAD) {
  if (!(block > 1) || bytes.length % block === 0) return bytes;
  const out = new Uint8Array(Math.ceil(bytes.length / block) * block).fill(0x20);
  out.set(bytes);
  return out;
}

/**
 * The plaintext of a record. A message with a JSON body (or none) is its JSON text. A message with
 * a body of raw bytes (a file, a multipart form) is a frame, so the bytes travel as they are:
 *   0x01 ‖ headLength(4, BE) ‖ bodyLength(4, BE) ‖ head JSON ‖ body
 * A JSON text never starts with 0x01, so the receiver can tell. Padding follows either form.
 */
export function encodeMessage(head, bytes) {
  const json = utf8(JSON.stringify(head));
  if (bytes === undefined) return json;
  const out = new Uint8Array(9 + json.length + bytes.length);
  const view = new DataView(out.buffer);
  out[0] = 1;
  view.setUint32(1, json.length);
  view.setUint32(5, bytes.length);
  out.set(json, 9);
  out.set(bytes, 9 + json.length);
  return out;
}
/** The message of a record plaintext; a framed body is returned as `bytes` on the message. */
export function decodeMessage(plain) {
  if (plain[0] !== 1) return JSON.parse(fromUtf8(plain));
  if (plain.length < 9) throw new Error('bad frame');
  const view = new DataView(plain.buffer, plain.byteOffset, 9);
  const headLength = view.getUint32(1), bodyLength = view.getUint32(5);
  if (9 + headLength + bodyLength > plain.length) throw new Error('bad frame');
  const head = JSON.parse(fromUtf8(plain.subarray(9, 9 + headLength)));
  if (!head || typeof head !== 'object') throw new Error('bad frame');
  head.bytes = plain.subarray(9 + headLength, 9 + headLength + bodyLength);
  return head;
}

/** request record: counter ‖ GCM_c2s({m,p,b,h}); `pad` is the padding block in bytes (0 = none); `bytes` is a raw body */
export async function sealRequest(keys, ctr, msg, pad = 0, bytes) {
  return concat(ctrBytes(ctr), await seal(keys.c2s, ctr, AAD_REQ, padJson(encodeMessage(msg, bytes), pad)));
}
/** response record: parse GCM_s2c bound to the request counter */
export async function openResponse(keys, reqCtr, buf) {
  const sctr = Number(new DataView(buf.buffer, buf.byteOffset, 8).getBigUint64(0));
  let plain = await openRaw(keys.s2c, sctr, concat(AAD_RES, ctrBytes(reqCtr)), buf.subarray(8));
  if (plain.length >= 5 && plain[0] === 0) {
    const length = new DataView(plain.buffer, plain.byteOffset + 1, 4).getUint32(0);
    plain = await inflateRaw(plain.subarray(5, 5 + length));
  }
  return decodeMessage(plain);
}
