/** Protocol version sent in the handshake. */
export declare const VERSION: 1;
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
}

/** The inner response carried by a response record. */
export interface ResponseMessage {
  /** HTTP status of the inner response. */
  s: number;
  /** Body: parsed JSON, or a string when the response was not JSON. Absent when empty. */
  b?: unknown;
}

/** Build a request record: 8-byte counter, then AES-GCM(c2s) of the JSON message. */
export declare function sealRequest(keys: Pick<SessionKeys, 'c2s'>, counter: number, message: RequestMessage): Promise<Uint8Array>;
/** Open a response record that answers the request sent with `requestCounter`. */
export declare function openResponse(keys: Pick<SessionKeys, 's2c'>, requestCounter: number, record: Uint8Array): Promise<ResponseMessage>;

/** Compile a path pattern: `*` is one path segment, `**` any depth, a trailing `/**` also matches the path itself. */
export declare function glob(pattern: string): RegExp;
/** `(patterns) => (path) => boolean`. The query string is ignored. */
export declare function pathMatcher(patterns?: readonly string[] | null): (path: string) => boolean;
