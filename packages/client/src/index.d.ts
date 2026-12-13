import type { SuiteId } from '@veilgate-io/core';

export { SUITES, DEFAULT_SUITES, VERSION } from '@veilgate-io/core';
export type { Suite, SuiteId } from '@veilgate-io/core';

/**
 * A `fetch`-compatible function. The tunnel calls it as `transport(url, { method, headers, body })`
 * with a string or `Uint8Array` body, and reads `status`, `ok`, `json()`, `text()` and
 * `arrayBuffer()` from the response.
 */
export type VeilgateTransport = typeof fetch;

export interface VeilgateTunnelOptions {
  /** `false` = no tunnel at all: every call goes out as an ordinary request with the same return shape. Default `true`. */
  enabled?: boolean;
  /** Returns the shared access token. Called at each handshake; it must return synchronously. Required unless `enabled` is `false`. */
  getToken?: () => string;
  /** Prefix of the tunnel endpoints `/hello` and `/call`, e.g. `'/pq'` or `'https://api.example.com/pq'`. Default `''`. */
  baseUrl?: string;
  /** Cipher suites this client allows, most preferred first. Default `['hybrid-768', 'hybrid-1024']`. */
  suites?: SuiteId[];
  /** Tunnel only the paths matching these patterns; everything else is sent as an ordinary request. Default: tunnel every path. */
  only?: string[];
  /** Prefix for requests that do not go through the tunnel. Default `''`. */
  plainBaseUrl?: string;
  /** A `fetch`-compatible function. Default: the global `fetch`. */
  transport?: VeilgateTransport;
}

export interface CallOptions {
  /** Request headers. Inside the tunnel they are encrypted with the rest of the request. */
  headers?: Record<string, string>;
}

export interface CallResult<T = any> {
  /** HTTP status of your server's response. */
  status: number;
  /** Parsed JSON, a string when the response was not JSON, or `undefined` when it was empty. */
  body: T;
}

export interface TunnelStatus {
  suite: SuiteId;
  level: 3 | 5;
  /** `Date.now()` at the end of the handshake. */
  since: number;
}

export type VeilgateErrorCode =
  | 'unauthorized'
  | 'locked'
  | 'suite_required'
  | 'negotiation'
  | 'handshake'
  | 'decrypt'
  | 'http'
  | (string & {});

export declare class VeilgateError extends Error {
  constructor(status: number, message: string, code?: VeilgateErrorCode);
  /** HTTP status: of the tunnel endpoint for tunnel failures, of your server's response for code `'http'`. */
  status: number;
  code?: VeilgateErrorCode;
}

export declare class VeilgateTunnel {
  constructor(options?: VeilgateTunnelOptions);
  readonly enabled: boolean;
  /** Session details once the handshake has completed, otherwise `null`. */
  readonly status: TunnelStatus | null;
  /** Whether a request for this path travels inside the tunnel. */
  tunnels(path: string): boolean;
  /** Drop the session keys. The next call performs a new handshake. */
  reset(): void;
  /** One request. Resolves with the status and body whatever the status; rejects with `VeilgateError` only when the tunnel itself fails. */
  call<T = any>(method: string, path: string, body?: unknown, options?: CallOptions): Promise<CallResult<T>>;
  /** Like `call`, but resolves with the body and rejects with `VeilgateError` (code `'http'`) on a non-2xx status. */
  json<T = any>(method: string, path: string, body?: unknown, options?: CallOptions): Promise<T>;
  get<T = any>(path: string, options?: CallOptions): Promise<T>;
  del<T = any>(path: string, options?: CallOptions): Promise<T>;
  post<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
  put<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
  patch<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
}
