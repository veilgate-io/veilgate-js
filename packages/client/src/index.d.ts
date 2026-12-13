import type { SuiteId } from '@veilgate-io/core';

export { SUITES, DEFAULT_SUITES, VERSION } from '@veilgate-io/core';
export type { Suite, SuiteId } from '@veilgate-io/core';

/**
 * A `fetch`-compatible function. The tunnel calls it as `transport(url, { method, headers, body })`
 * with a string or `Uint8Array` body, and reads `status`, `ok`, `json()`, `text()` and
 * `arrayBuffer()` from the response.
 */
export type VeilgateTransport = typeof fetch;

/** Handshake JSON field names. Each defaults to its own key name. Changing them affects the plaintext `/open` exchange and the 426 body only. */
export interface VeilgateHandshakeFields {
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

export interface VeilgateTunnelOptions {
  /** `false` = no tunnel at all: every call goes out as an ordinary request with the same return shape. Default `true`. */
  enabled?: boolean;
  /** Returns the shared access token. Called at each handshake; it must return synchronously. Required unless `enabled` is `false`. */
  getToken?: () => string;
  /** Prefix of the tunnel endpoints, e.g. `'/pq'` or `'https://api.example.com/pq'`. Requests go to `{baseUrl}{openPath}` and `{baseUrl}{callPath}`. Default `''`. */
  baseUrl?: string;
  /** Plaintext handshake path segment appended to `baseUrl`. Default `'/open'`. Must match the server's `openPath`. */
  openPath?: string;
  /** Encrypted-record path segment appended to `baseUrl`. Default `'/call'`. Must match the server's `callPath`. */
  callPath?: string;
  /**
   * Header carrying the session id. Default: none, the session id is the first 16 bytes of the
   * request body. Must match the server's `sessionHeader`.
   */
  sessionHeader?: string;
  /**
   * `credentials` of the tunnel's own requests. `'omit'` keeps cookies off them; cookies on the
   * outer request travel outside the record. Default: the transport's own default.
   */
  credentials?: 'omit' | 'same-origin' | 'include';
  /**
   * Rename the plaintext handshake JSON fields. Applies only to the `/open` request and response and the 426 body;
   * the encrypted records are unchanged. Keys default to their own names. Must match the server's `fields`.
   */
  fields?: VeilgateHandshakeFields;
  /** Cipher suites this client allows, most preferred first. Default `['hybrid-768', 'hybrid-1024']`. */
  suites?: SuiteId[];
  /** Tunnel only the paths matching these patterns; everything else is sent as an ordinary request. Default: tunnel every path. */
  only?: string[];
  /** Prefix for requests that do not go through the tunnel. Default `''`. */
  plainBaseUrl?: string;
  /** A `fetch`-compatible function. Default: the global `fetch`. */
  transport?: VeilgateTransport;
  /**
   * Pad request records to a multiple of this many bytes, so the length of a record does not tell
   * requests apart. Default `256`; `0` turns padding off. The server pads its responses on its own.
   */
  pad?: number;
  /** WebSocket path segment appended to `baseUrl`. Default `'/ws'`. Must match the server's `wsPath`. */
  wsPath?: string;
  /** WebSocket implementation used by `webSocket()`. Default: the global `WebSocket` (browsers, Node 22+). */
  WebSocket?: unknown;
}

export interface WebSocketOptions {
  /** Subprotocols offered to your server's WebSocket endpoint. */
  protocols?: string | string[];
  /** Headers for your server's WebSocket handshake, e.g. `Authorization`. Encrypted with the rest. */
  headers?: Record<string, string>;
}

export interface CallOptions {
  /** Request headers. Inside the tunnel they are encrypted with the rest of the request. */
  headers?: Record<string, string>;
  /** Abort the call. */
  signal?: AbortSignal;
}

/** Options of `request()`. */
export interface RequestOptions extends CallOptions {
  /** The body as `fetch` takes it. A string is the body text itself, not a JSON value. */
  body?: string | FormData | Blob | URLSearchParams | ArrayBuffer | ArrayBufferView;
  /** Called while the request is sent: bytes sent so far, and in all. Browsers only. */
  onUpload?: (loaded: number, total: number) => void;
  /** Called while the response arrives: bytes received so far, and in all (0 when unknown). Browsers only. */
  onDownload?: (loaded: number, total: number) => void;
}

export interface RequestResult {
  status: number;
  /** Response headers of your server, lower-case names. */
  headers: Record<string, string | string[]>;
  /** The response body, or `undefined` when it is empty. */
  bytes?: Uint8Array;
}

export interface CallResult<T = any> {
  /** HTTP status of your server's response. */
  status: number;
  /**
   * Parsed JSON, a string for a text response, a `Uint8Array` for anything else (an image, a
   * download), or `undefined` when the response was empty.
   */
  body: T;
  /** Response headers of your server, lower-case names. A header sent more than once is an array. */
  headers: Record<string, string | string[]>;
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
  | 'rate_limited'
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
  /** Perform the handshake now (for example while the page loads) instead of on the first call. */
  connect(): Promise<void>;
  /**
   * Open a WebSocket to `path` on your server through the tunnel. The path, headers, subprotocols
   * and every message are encrypted; the result is used like a browser `WebSocket`.
   */
  webSocket(path: string, options?: WebSocketOptions): VeilgateSocket;
  /** Drop the session keys. The next call performs a new handshake. */
  reset(): void;
  /**
   * `fetch` through the tunnel: the same arguments and a standard `Response`. Uploads (`FormData`,
   * `Blob`, `File`, buffers) and downloads (`blob()`, `arrayBuffer()`) pass byte for byte. Paths the
   * tunnel does not cover and other origins are sent as ordinary requests.
   */
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  /** One tunnelled request with a `fetch`-style body, returning the response bytes. Reports transfer progress. */
  request(method: string, path: string, options?: RequestOptions): Promise<RequestResult>;
  /**
   * Replace the page's `fetch` and `XMLHttpRequest` so that existing code (fetch, axios, any
   * XHR-based library) uses the tunnel for the paths it covers, unchanged. Returns a function
   * that restores the originals.
   */
  install(target?: object): () => void;
  /** The API path of a URL, or `null` when it is not addressed to this API (another origin). */
  pathOf(url: string): string | null;
  /**
   * One request. `body` is a JSON value, or `FormData`, a `Blob`, `URLSearchParams` or a buffer,
   * which are sent byte for byte. Resolves with the status and body whatever the status; rejects
   * with `VeilgateError` only when the tunnel itself fails.
   */
  call<T = any>(method: string, path: string, body?: unknown, options?: CallOptions): Promise<CallResult<T>>;
  /** Like `call`, but resolves with the body and rejects with `VeilgateError` (code `'http'`) on a non-2xx status. */
  json<T = any>(method: string, path: string, body?: unknown, options?: CallOptions): Promise<T>;
  get<T = any>(path: string, options?: CallOptions): Promise<T>;
  del<T = any>(path: string, options?: CallOptions): Promise<T>;
  post<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
  put<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
  patch<T = any>(path: string, body?: unknown, options?: CallOptions): Promise<T>;
}

/** A WebSocket through the tunnel, created by `VeilgateTunnel.webSocket()`. Same events and members as a browser `WebSocket`. */
export declare class VeilgateSocket extends EventTarget {
  static readonly CONNECTING: 0;
  static readonly OPEN: 1;
  static readonly CLOSING: 2;
  static readonly CLOSED: 3;
  /** The path this socket was opened for. */
  readonly url: string;
  readonly readyState: 0 | 1 | 2 | 3;
  /** The subprotocol your server selected, or `''`. */
  readonly protocol: string;
  readonly extensions: string;
  readonly bufferedAmount: number;
  /** Binary messages arrive as `ArrayBuffer`. */
  binaryType: 'arraybuffer';
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent<string | ArrayBuffer>) => void) | null;
  /** `event.code`, `event.reason` and `event.wasClean` as on a browser `CloseEvent`. */
  onclose: ((event: Event & { code: number; reason: string; wasClean: boolean }) => void) | null;
  onerror: ((event: Event) => void) | null;
  send(data: string | ArrayBuffer | ArrayBufferView | Blob): void;
  /** `code` is 1000 or in 3000-4999. */
  close(code?: number, reason?: string): void;
}
