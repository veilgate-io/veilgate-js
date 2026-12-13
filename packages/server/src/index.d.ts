import type { IncomingMessage, ServerResponse } from 'node:http';
import type { SuiteId } from '@veilgate-io/core';

/** What a session store keeps for one tunnel session. */
export interface SessionData {
  suite: SuiteId;
  /** Client-to-server record key, 32 bytes. */
  c2s: Buffer;
  /** Server-to-client record key, 32 bytes. */
  s2c: Buffer;
  /** Channel-binding material, 32 bytes. */
  chan: Buffer;
  /** True once one request record has been opened with this session. */
  authenticated: boolean;
}

/**
 * Where tunnel sessions and failure counters live. Implement it on shared storage (for example
 * Redis) to run more than one server instance without sticky sessions. Methods may return
 * promises or plain values.
 */
export interface SessionStore {
  /** Store a new, not yet authenticated session that expires after `pendingTtlMs`. */
  create(sid: string, data: SessionData, pendingTtlMs: number): void | Promise<void>;
  /** The session, or `null` when unknown or expired. */
  find(sid: string): SessionData | null | Promise<SessionData | null>;
  /**
   * Record a request counter. Return `false` when it was already seen (a replay). Otherwise
   * remember it (at most `seenMax` counters per session), mark the session authenticated,
   * extend its lifetime to `idleTtlMs` from now and return `true`. Must be atomic per session.
   */
  acceptCounter(sid: string, counter: number, seenMax: number, idleTtlMs: number): boolean | Promise<boolean>;
  /** The next response counter for the session: 1, 2, 3 ... never reused. `null` when the session is gone. */
  nextOutCounter(sid: string): number | null | Promise<number | null>;
  delete(sid: string): void | Promise<void>;
  /** Count one failed record for `key`; the count starts over `windowMs` after the first failure. Returns the count. */
  recordFailure(key: string, windowMs: number): number | Promise<number>;
  /** Failures currently counted for `key`. */
  failures(key: string): number | Promise<number>;
}

/** The default store: in the memory of one process. */
export declare class MemorySessionStore implements SessionStore {
  constructor(options?: {
    /** Millisecond clock, for tests. */
    clock?: () => number;
    /** A session is dropped this long after its handshake, however busy it is. Default 24 hours; `0` = no limit. */
    maxLifetimeMs?: number;
    /** Sessions that may wait for their first record at once; beyond it the oldest is dropped. Default 10000; `0` = no limit. */
    maxPending?: number;
    /** How often expired entries are collected. Default 5000. */
    sweepIntervalMs?: number;
  });
  create(sid: string, data: SessionData, pendingTtlMs: number): Promise<void>;
  find(sid: string): Promise<SessionData | null>;
  acceptCounter(sid: string, counter: number, seenMax: number, idleTtlMs: number): Promise<boolean>;
  nextOutCounter(sid: string): Promise<number | null>;
  delete(sid: string): Promise<void>;
  recordFailure(key: string, windowMs: number): Promise<number>;
  failures(key: string): Promise<number>;
  /** Number of live sessions. */
  readonly size: number;
}

/** Handshake JSON field names. Each defaults to its own key name. Changing them affects the plaintext `/open` exchange and the 426 body only. */
export interface VeilgateFields {
  /** Protocol version field (request and response). Default `'v'`. */
  v?: string;
  /** Offered suite ids field (request). Default `'suites'`. */
  suites?: string;
  /** Client public key field (request). Default `'pk'`. */
  pk?: string;
  /** Chosen suite id field (response and 426 body). Default `'suite'`. */
  suite?: string;
  /** Session id field (response). Default `'sid'`. */
  sid?: string;
  /** KEM ciphertext field (response). Default `'ct'`. */
  ct?: string;
}

export interface VeilgateOptions {
  /** `false` = the adapter does nothing: no tunnel endpoints, no protected paths. Default `true`. */
  enabled?: boolean;
  /** The shared access token. Never sent over the wire: it salts the key schedule. Required (or `getToken`) unless `enabled` is `false`. */
  token?: string;
  /** Instead of `token`, e.g. to read it from a secret manager. Called at each handshake. */
  getToken?: () => string | Promise<string>;
  /** Where the open and call endpoints are served. The full paths are `{basePath}{openPath}` and `{basePath}{callPath}`. Default `'/pq'`. */
  basePath?: string;
  /** Plaintext handshake path segment appended to `basePath`. Default `'/open'`. Must match the client's `openPath`. */
  openPath?: string;
  /** Encrypted-record path segment appended to `basePath`. Default `'/call'`. Must match the client's `callPath`. */
  callPath?: string;
  /**
   * Header carrying the session id, compared case-insensitively. Default: none, the session id is
   * the first 16 bytes of the request body. Must match the client's `sessionHeader`.
   */
  sessionHeader?: string;
  /** `false` = the tunnel endpoints answer errors with a status and no body. Default `true`. */
  errorCodes?: boolean;
  /**
   * `false` = the restored request has only `Host` and the headers sent inside the record; cookies
   * and every other header of the outer request are dropped. Default `true`.
   */
  inheritHeaders?: boolean;
  /**
   * Patterns of paths whose responses are compressed before they are sealed. Do not list paths
   * whose response mixes a secret with input an attacker can choose.
   */
  compress?: string[];
  /**
   * Rename the plaintext handshake JSON fields. Applies only to the `/open` request and response and the 426 body;
   * the encrypted records and the error codes are unchanged. Keys default to their own names. Must match the client's `fields`.
   */
  fields?: VeilgateFields;
  /** Minimum NIST level a client must negotiate: 3 accepts both suites, 5 only `hybrid-1024`. Default 3. */
  minLevel?: 3 | 5;
  /** Path patterns that are answered only through the tunnel, e.g. `'/auth/**'`. A plain request gets 403. */
  protectedPaths?: string[];
  /** Session store. Default: a `MemorySessionStore`. */
  store?: SessionStore;
  /** Idle lifetime of a session, in ms. Default 24 hours. */
  sessionTtlMs?: number;
  /** Lifetime of a session that has not yet delivered a valid record, in ms. Default 60 seconds. */
  pendingTtlMs?: number;
  /** Request counters remembered per session for replay detection. Default 1024. */
  seenMax?: number;
  /** Largest tunnelled request record, in bytes. Default 1048576 (1 MiB). */
  maxBodySize?: number;
  /** Failed records per client before it gets 429. Defaults: 10 failures, 15 minutes. `maxFailures: 0` turns it off. */
  lockout?: { maxFailures?: number; durationMs?: number };
  /** CORS for the tunnel endpoints. Default: no CORS headers. */
  cors?: { allowedOrigins?: string[]; allowCredentials?: boolean };
  /** Identifies a client for the lockout. Default: the socket address (`request.ip` on Fastify). */
  clientKey?: (req: IncomingMessage) => string;
  /** Tokens still accepted while clients move to the current one (token rotation), newest first. At most four are used. */
  previousTokens?: string[] | (() => string[] | Promise<string[]>);
  /** Handshakes answered per client before `429 rate_limited`. Defaults: 120 per 60000 ms. `max: 0` turns it off. */
  handshakeLimit?: { max?: number; windowMs?: number };
  /** Pad response records to a multiple of this many bytes. Default 256; `0` turns padding off. */
  pad?: number;
  /**
   * Response headers of your application that stay on the outer response. Every other header travels
   * inside the record. Default `['set-cookie']`: a browser stores a cookie only from a real response header.
   */
  outerHeaders?: string[];
  /** WebSocket path segment appended to `basePath`, served by `attachWebSocket()`. Default `'/ws'`. */
  wsPath?: string;
}

/** A plaintext answer: a JSON body, or `null` for the bare status (`errorCodes: false`). */
export interface EngineReply {
  status: number;
  json: Record<string, unknown> | null;
}
/** The answer to a handshake: a sealed reply (`bytes`), or a plaintext error. */
export type HelloReply = { status: number; bytes: Buffer; json?: undefined } | (EngineReply & { bytes?: undefined });

/** Passed from `open()` to `seal()`. */
export interface RecordContext {
  sid: string;
  s2c: Buffer;
  counter: number;
  /** Whether the response of this request may be compressed. */
  compress: boolean;
}

export type OpenResult =
  /** The record was refused; answer with this status and JSON, in plaintext. */
  | { error: EngineReply }
  /** The record opened but does not hold a valid request; answer with a sealed 400. */
  | { ctx: RecordContext; invalid: true; error?: undefined }
  /** The inner request. Header names are lower-case. */
  | {
      ctx: RecordContext;
      method: string;
      path: string;
      headers: Record<string, string>;
      /** The JSON body, or `undefined` when there is none or the body is `raw`. */
      body: unknown;
      /** A body sent as bytes (a file, a multipart form): hand it to the application unchanged. */
      raw?: Buffer;
      invalid?: undefined;
      error?: undefined;
    };

/** The server half of the protocol, independent of any web framework. Use it to write an adapter. */
export declare class VeilgateEngine {
  constructor(options?: VeilgateOptions);
  readonly enabled: boolean;
  /** Full path of the plaintext handshake endpoint (`{basePath}{openPath}`). */
  readonly openPath: string;
  /** Full path of the encrypted-record endpoint (`{basePath}{callPath}`). */
  readonly callPath: string;
  /** Resolved session-id header name, lower-cased; `''` when the session id travels in the body. */
  readonly sessionHeader: string;
  readonly errorCodes: boolean;
  readonly inheritHeaders: boolean;
  /** `{ error: code }`, or `null` when error codes are switched off. */
  errorBody(code: string): { error: string } | null;
  /** Resolved handshake field names (defaults merged with the `fields` option). */
  readonly fields: Required<VeilgateFields>;
  readonly minLevel: number;
  /** Suite ids this server accepts, weakest first. */
  readonly allowed: SuiteId[];
  readonly store: SessionStore;
  readonly maxBodySize: number;
  /** Whether a path matches `protectedPaths`. */
  isProtected(path: string): boolean;
  locked(client: string): Promise<boolean>;
  /** Answer the handshake `POST {openPath}`. `request` is the raw request body (a sealed envelope). */
  hello(request: Buffer, client: string): Promise<HelloReply>;
  /**
   * Open the body of `POST {callPath}`. `sid` is the session header value; without a session
   * header the session id is read from the first 16 bytes of `record`.
   */
  open(sid: string | undefined, record: Buffer, client: string): Promise<OpenResult>;
  /** Seal the inner response into one record. */
  seal(ctx: RecordContext, status: number, body?: unknown, headers?: Record<string, string | string[]>): Promise<Buffer>;
  /** Sort application response headers into those carried inside the record and those left on the outer response. */
  splitHeaders(headers: Record<string, string | number | string[] | undefined>): {
    inner: Record<string, string | string[]>;
    outer: Record<string, string | number | string[]>;
  };
  /** The key sets a record of this session may be sealed with (more than one only during a token rotation), or `null`. */
  findSession(sid: string): Promise<Array<{ key: string; session: SessionData }> | null>;
  /** Response bytes as the value carried in a record: parsed JSON, else a string, `undefined` when empty. */
  static bodyValue(bytes: Buffer | null | undefined, contentType?: string | string[] | number): unknown;
  /** CORS headers for the tunnel endpoints, or `{}` when the origin is not allowed. */
  corsHeaders(origin: string | undefined): Record<string, string>;
}

export interface VeilgateMiddleware {
  (req: IncomingMessage, res: ServerResponse, next: (error?: unknown) => void): Promise<void>;
  readonly engine: VeilgateEngine;
}

/** Middleware for Express, Connect and anything else that calls `(req, res, next)`. Mount it before your routes. */
export declare function veilgate(options: VeilgateOptions | VeilgateEngine): VeilgateMiddleware;

/** Wrap a plain Node request listener: `createServer(withVeilgate(options, handler))`. */
export declare function withVeilgate(
  options: VeilgateOptions | VeilgateEngine,
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): (req: IncomingMessage, res: ServerResponse) => Promise<void>;

/** Add the tunnel routes and the protected-path hook to a Fastify instance directly. Returns the engine. */
export declare function attachFastify(fastify: any, options: VeilgateOptions | VeilgateEngine): VeilgateEngine;

/** Fastify plugin: `await app.register(veilgateFastify, options)`. It is not encapsulated: it applies to the instance it is registered on. */
export declare function veilgateFastify(fastify: any, options: VeilgateOptions, done: (error?: Error) => void): void;

export interface WebSocketRelayOptions {
  /** Where your application's WebSocket server listens, e.g. `'ws://127.0.0.1:3000'`. Default: this same server, over loopback. */
  upstream?: string;
  /** Time for the client's first record and for your application to accept the connection, in ms. Default 10000. */
  connectTimeoutMs?: number;
}

/**
 * Serve WebSockets through the tunnel on a Node HTTP(S) server (`fastify.server`, `app.getHttpServer()`).
 * Each tunnelled connection is relayed to your application's own WebSocket endpoint. Needs the `ws` package.
 */
export declare function attachWebSocket(
  server: import('node:http').Server,
  target: VeilgateEngine | VeilgateMiddleware | VeilgateOptions,
  options?: WebSocketRelayOptions,
): Promise<{ engine: VeilgateEngine; connections: Set<object>; close(): void }>;
