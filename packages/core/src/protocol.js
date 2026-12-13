// Veilgate protocol v1 — crypto core shared by browser (WebCrypto) and Node (node:crypto).
// Suites, key schedule and AES-256-GCM records, per SPEC.md. No DOM, no network: pure functions.
import { ml_kem768_x25519, ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';

export const VERSION = 1;
export const TAG = 16;

// Cipher suites. `kem` is a noble preset; everything else is fixed by SPEC.md §1.
export const SUITES = {
  'hybrid-768': { id: 'hybrid-768', kem: ml_kem768_x25519, level: 3, label: 'veilgate v1 hybrid-768', publicKey: 1216, cipherText: 1120 },
  'hybrid-1024': { id: 'hybrid-1024', kem: ml_kem1024_p384, level: 5, label: 'veilgate v1 hybrid-1024', publicKey: 1665, cipherText: 1665 },
};
export const DEFAULT_SUITES = ['hybrid-768', 'hybrid-1024'];
export const suiteByLevel = (minLevel) => Object.values(SUITES).filter((s) => s.level >= minLevel).sort((a, b) => a.level - b.level);

// --- byte helpers (work the same in browser and Node) ---
const te = new TextEncoder();
const td = new TextDecoder();
export const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
export const toB64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
export const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
export const toB64url = (u8) => toB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const ctrBytes = (ctr) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(ctr)); return b; };
export const nonce = (ctr) => concat(new Uint8Array(4), ctrBytes(ctr));
export const utf8 = (s) => te.encode(s);
export const fromUtf8 = (u8) => td.decode(u8);

// --- WebCrypto (browser) or node:webcrypto; both expose crypto.subtle ---
function subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('WebCrypto unavailable: serve over HTTPS or localhost (a secure context)');
  return s;
}
export const sha256 = async (u8) => new Uint8Array(await subtle().digest('SHA-256', u8));
const importHkdf = (ikm) => subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
export const hkdf = async (ikm, salt, info, bytes) => new Uint8Array(await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, await importHkdf(ikm), bytes * 8));
export const aesKey = (raw) => subtle().importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
export const seal = async (key, ctr, aad, plain) => new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: nonce(ctr), additionalData: aad, tagLength: TAG * 8 }, key, plain));
export const openRaw = async (key, ctr, aad, data) => new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: nonce(ctr), additionalData: aad, tagLength: TAG * 8 }, key, data));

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

/** request record: counter ‖ GCM_c2s({m,p,b,h}); `pad` is the padding block in bytes (0 = none) */
export async function sealRequest(keys, ctr, msg, pad = 0) {
  return concat(ctrBytes(ctr), await seal(keys.c2s, ctr, AAD_REQ, padJson(utf8(JSON.stringify(msg)), pad)));
}
/** response record: parse GCM_s2c bound to the request counter */
export async function openResponse(keys, reqCtr, buf) {
  const sctr = Number(new DataView(buf.buffer, buf.byteOffset, 8).getBigUint64(0));
  const plain = await openRaw(keys.s2c, sctr, concat(AAD_RES, ctrBytes(reqCtr)), buf.subarray(8));
  return JSON.parse(fromUtf8(plain));
}
