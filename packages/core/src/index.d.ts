/** Protocol version sent in the handshake. */
export declare const VERSION: 2;
/** AES-GCM tag length in bytes. */
export declare const TAG: 16;

export type SuiteId = 'hybrid-768' | 'hybrid-1024';

/** The hybrid KEM behind a suite (a `@noble/post-quantum` preset). */
export interface Kem {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export interface Suite {
  id: SuiteId;
  kem: Kem;
  /** NIST security level. */
  level: 3 | 5;
  /** HKDF info prefix. */
  label: string;
  /** Public key length in bytes. */
  publicKey: number;
  /** KEM ciphertext length in bytes. */
  cipherText: number;
}

export declare const SUITES: Record<SuiteId, Suite>;
/** `['hybrid-768', 'hybrid-1024']` */
export declare const DEFAULT_SUITES: SuiteId[];
/** Suites at or above `minLevel`, weakest first. */
export declare function suiteByLevel(minLevel: number): Suite[];

// Byte helpers
export declare function concat(...parts: Uint8Array[]): Uint8Array;
export declare function toB64(bytes: Uint8Array): string;
export declare function fromB64(b64: string): Uint8Array;
export declare function toB64url(bytes: Uint8Array): string;
export declare function fromB64url(text: string): Uint8Array;
/** Random bytes from the WebCrypto generator captured when the module loaded. */
export declare function randomBytes(length: number): Uint8Array;

/** Length of the random nonce in front of a handshake envelope. */
export declare const ENVELOPE_NONCE: 12;
export declare const AAD_OPEN: Uint8Array;
export declare const AAD_OPENED: Uint8Array;
/** The two keys that seal the handshake messages, derived from the token alone. */
export declare function openKeys(token: string): Promise<{ c2s: CryptoKey; s2c: CryptoKey }>;
/** `nonce(12) ‖ AES-GCM(plain)` with a random nonce. */
export declare function sealEnvelope(key: CryptoKey, aad: Uint8Array, plain: Uint8Array): Promise<Uint8Array>;
export declare function openEnvelope(key: CryptoKey, aad: Uint8Array, envelope: Uint8Array): Promise<Uint8Array>;
/** Whether this runtime can read compressed responses (`DecompressionStream`). */
export declare const canInflate: boolean;
export declare function inflateRaw(bytes: Uint8Array): Promise<Uint8Array>;
/** The counter as 8 big-endian bytes. */
export declare function ctrBytes(counter: number | bigint): Uint8Array;
/** The 12-byte AES-GCM nonce for a counter: 4 zero bytes, then the counter. */
export declare function nonce(counter: number | bigint): Uint8Array;
export declare function utf8(text: string): Uint8Array;
export declare function fromUtf8(bytes: Uint8Array): string;

// WebCrypto primitives. They throw when `crypto.subtle` is unavailable (an insecure context).
export declare function sha256(bytes: Uint8Array): Promise<Uint8Array>;
export declare function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, bytes: number): Promise<Uint8Array>;
export declare function aesKey(raw: Uint8Array): Promise<CryptoKey>;
/** AES-256-GCM encrypt; the result is ciphertext followed by the 16-byte tag. */
export declare function seal(key: CryptoKey, counter: number | bigint, aad: Uint8Array, plain: Uint8Array): Promise<Uint8Array>;
/** AES-256-GCM decrypt; rejects when the tag does not verify. */
export declare function openRaw(key: CryptoKey, counter: number | bigint, aad: Uint8Array, data: Uint8Array): Promise<Uint8Array>;

export interface SessionKeys {
  /** Client-to-server record key. */
  c2s: CryptoKey;
  /** Server-to-client record key. */
  s2c: CryptoKey;
  /** 32 bytes of channel-binding material. */
  chan: Uint8Array;
}

/** Derive the session keys from the KEM shared secret, the access token and the handshake transcript. */
export declare function deriveKeys(
  suite: Pick<Suite, 'label'>,
  sharedSecret: Uint8Array,
  token: string,
  publicKey: Uint8Array,
  cipherText: Uint8Array,
): Promise<SessionKeys>;

export declare const AAD_REQ: Uint8Array;
export declare const AAD_RES: Uint8Array;

/** The inner request carried by a request record. */
export interface RequestMessage {
  /** HTTP method. */
  m: string;
  /** Path with query string. */
  p: string;
  /** Body: any JSON value. */
  b?: unknown;
  /** Request headers. */
  h?: Record<string, string>;
  /** `1` when the sender can read a compressed response. */
  z?: 1;
}

/** The inner response carried by a response record. */
export interface ResponseMessage {
  /** HTTP status of the inner response. */
  s: number;
  /** Body: parsed JSON, or a string when the response was not JSON. Absent when empty. */
  b?: unknown;
  /** Response headers that travel inside the tunnel. A header sent more than once is an array. */
  h?: Record<string, string | string[]>;
}

/** Build a request record: 8-byte counter, then AES-GCM(c2s) of the JSON message. */
export declare function sealRequest(keys: Pick<SessionKeys, 'c2s'>, counter: number, message: RequestMessage, pad?: number, bytes?: Uint8Array): Promise<Uint8Array>;
/** A record plaintext: the JSON text of `head`, or with `bytes` the frame `0x01 ‖ headLength(4) ‖ bodyLength(4) ‖ head ‖ bytes`. */
export declare function encodeMessage(head: object, bytes?: Uint8Array): Uint8Array;
/** The message of a record plaintext. A framed body is returned as `bytes` on the message. */
export declare function decodeMessage<T = any>(plain: Uint8Array): T & { bytes?: Uint8Array };
/** Open a response record that answers the request sent with `requestCounter`. */
export declare function openResponse(keys: Pick<SessionKeys, 's2c'>, requestCounter: number, record: Uint8Array): Promise<ResponseMessage & { bytes?: Uint8Array }>;

/** Compile a path pattern: `*` is one path segment, `**` any depth, a trailing `/**` also matches the path itself. */
export declare function glob(pattern: string): RegExp;
/** `(patterns) => (path) => boolean`. The query string is ignored. */
export declare function pathMatcher(patterns?: readonly string[] | null): (path: string) => boolean;

/** Default padding block, in bytes: 256. */
export declare const DEFAULT_PAD: 256;
/** Pad a JSON text with trailing spaces to a multiple of `block` bytes. `block` ≤ 1 returns it unchanged. */
export declare function padJson(bytes: Uint8Array, block?: number): Uint8Array;

// Channels: a WebSocket inside the tunnel (SPEC §13).
/** Length of the connection nonces `sn` and `cn`, in bytes. */
export declare const CHANNEL_NONCE: 16;
export declare const AAD_WSC: Uint8Array;
export declare const AAD_WSS: Uint8Array;
export declare const FRAME_TEXT: 1;
export declare const FRAME_BINARY: 2;
export declare const FRAME_CLOSE: 3;
export declare const CLOSE_BAD_FRAME: 4400;
export declare const CLOSE_SESSION: 4401;
export declare const CLOSE_UNAUTHORIZED: 4403;
export declare const CLOSE_LOCKED: 4429;
export declare const CLOSE_UPSTREAM: 4502;
export interface ChannelKeys { c2s: CryptoKey; s2c: CryptoKey }
/** Derive the record keys of one WebSocket connection from the session's `chan` and both nonces. */
export declare function deriveChannelKeys(chan: Uint8Array, serverNonce: Uint8Array, clientNonce: Uint8Array): Promise<ChannelKeys>;
export declare function sealChannel(key: CryptoKey, counter: number, aad: Uint8Array, plain: Uint8Array): Promise<Uint8Array>;
/** Rejects unless the record carries exactly `counter` and authenticates. */
export declare function openChannel(key: CryptoKey, counter: number, aad: Uint8Array, record: Uint8Array): Promise<Uint8Array>;
export declare function encodeFrame(type: number, payload: Uint8Array, block?: number): Uint8Array;
export declare function decodeFrame(plain: Uint8Array): { type: number; payload: Uint8Array };
export declare function encodeClose(code?: number, reason?: string): Uint8Array;
export declare function decodeClose(payload: Uint8Array): { code: number; reason: string };
