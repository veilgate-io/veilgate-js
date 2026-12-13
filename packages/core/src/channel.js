// Veilgate channels (SPEC.md §13): a WebSocket carried inside the tunnel. Shared by client and
// server; pure functions over WebCrypto, like protocol.js.
//
//   keys    okm = HKDF-SHA256(ikm = chan, salt = sn ‖ cn, info = "veilgate v1 ws", 64)
//           c2s = okm[0..32)   s2c = okm[32..64)
//   record  counter(8) ‖ AES-256-GCM(plain) ‖ tag(16), as in §3; AAD "wsc" (client → server) or
//           "wss" (server → client). Counters start at 1 and go up by exactly 1 per record.
//   frame   type(1) ‖ padLength(2) ‖ payload ‖ padLength zero bytes   (every record after the first)
import { concat, ctrBytes, hkdf, aesKey, seal, openRaw, utf8 } from './protocol.js';

/** Length of the two connection nonces, `sn` (server) and `cn` (client). */
export const CHANNEL_NONCE = 16;
export const AAD_WSC = utf8('wsc');
export const AAD_WSS = utf8('wss');
export const FRAME_TEXT = 1;
export const FRAME_BINARY = 2;
export const FRAME_CLOSE = 3;
/** Close codes a server uses on the outer WebSocket. */
export const CLOSE_BAD_FRAME = 4400;
export const CLOSE_SESSION = 4401;
export const CLOSE_UNAUTHORIZED = 4403;
export const CLOSE_LOCKED = 4429;
export const CLOSE_UPSTREAM = 4502;

const INFO = utf8('veilgate v1 ws');

/** The two record keys of one WebSocket connection, from the session's `chan` and both nonces. */
export async function deriveChannelKeys(chan, sn, cn) {
  if (sn.length !== CHANNEL_NONCE || cn.length !== CHANNEL_NONCE) throw new Error('bad channel nonce');
  const okm = await hkdf(chan, concat(sn, cn), INFO, 64);
  return { c2s: await aesKey(okm.subarray(0, 32)), s2c: await aesKey(okm.subarray(32, 64)) };
}

/** counter ‖ GCM(plain) */
export async function sealChannel(key, ctr, aad, plain) {
  return concat(ctrBytes(ctr), await seal(key, ctr, aad, plain));
}

/** Open a channel record; rejects unless it carries exactly the counter `ctr` and authenticates. */
export async function openChannel(key, ctr, aad, record) {
  if (record.length < 24) throw new Error('record too short');
  if (new DataView(record.buffer, record.byteOffset, 8).getBigUint64(0) !== BigInt(ctr)) throw new Error('unexpected counter');
  return openRaw(key, ctr, aad, record.subarray(8));
}

/** type ‖ padLength ‖ payload ‖ zeros, padded so the frame is a multiple of `block` bytes (0 = none). */
export function encodeFrame(type, payload, block = 0) {
  const body = 3 + payload.length;
  const pad = block > 1 ? Math.min(65535, (block - (body % block)) % block) : 0;
  const out = new Uint8Array(body + pad);
  out[0] = type;
  out[1] = pad >> 8; out[2] = pad & 255;
  out.set(payload, 3);
  return out;
}

/** → { type, payload }; throws on a malformed frame. */
export function decodeFrame(plain) {
  if (plain.length < 3) throw new Error('frame too short');
  const pad = (plain[1] << 8) | plain[2];
  if (3 + pad > plain.length) throw new Error('bad frame padding');
  return { type: plain[0], payload: plain.subarray(3, plain.length - pad) };
}

/** Payload of a close frame: code(2) ‖ reason (UTF-8). */
export function encodeClose(code = 1000, reason = '') {
  return concat(Uint8Array.of(code >> 8, code & 255), utf8(reason));
}
export function decodeClose(payload) {
  if (payload.length < 2) return { code: 1005, reason: '' };
  return { code: (payload[0] << 8) | payload[1], reason: new TextDecoder().decode(payload.subarray(2)) };
}
