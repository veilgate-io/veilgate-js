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
  constructor(options?: { clock?: () => number });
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

export interface VeilgateOptions {
  /** `false` = the adapter does nothing: no tunnel endpoints, no protected paths. Default `true`. */
  enabled?: boolean;
  /** The shared access token. Never sent over the wire: it salts the key schedule. Required (or `getToken`) unless `enabled` is `false`. */
  token?: string;
  /** Instead of `token`, e.g. to read it from a secret manager. Called at each handshake. */
  getToken?: () => string | Promise<string>;
  /** Where `/hello` and `/call` are served. Default `'/pq'`. */
  basePath?: string;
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
}

export interface EngineReply {
  status: number;
  json: Record<string, unknown>;
}

/** Passed from `open()` to `seal()`. */
export interface RecordContext {
  sid: string;
  s2c: Buffer;
  counter: number;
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
      body: unknown;
      invalid?: undefined;
      error?: undefined;
    };

/** The server half of the protocol, independent of any web framework. Use it to write an adapter. */
export declare class VeilgateEngine {
  constructor(options?: VeilgateOptions);
  readonly enabled: boolean;
  readonly helloPath: string;
  readonly callPath: string;
  readonly minLevel: number;
  /** Suite ids this server accepts, weakest first. */
  readonly allowed: SuiteId[];
  readonly store: SessionStore;
  readonly maxBodySize: number;
  /** Whether a path matches `protectedPaths`. */
  isProtected(path: string): boolean;
  locked(client: string): Promise<boolean>;
  /** Answer `POST {basePath}/hello`. `request` is the parsed JSON body. */
  hello(request: unknown, client: string): Promise<EngineReply>;
  /** Open the record of `POST {basePath}/call`. `sid` is the `X-PQ-Session` header. */
  open(sid: string | undefined, record: Buffer, client: string): Promise<OpenResult>;
  /** Seal the inner response into one record. */
  seal(ctx: RecordContext, status: number, body?: unknown): Promise<Buffer>;
  /** Response bytes as the value carried in a record: parsed JSON, else a string, `undefined` when empty. */
  static bodyValue(bytes: Buffer | null | undefined): unknown;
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
