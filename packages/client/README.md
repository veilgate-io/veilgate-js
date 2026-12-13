# @veilgate-io/client

The Veilgate client for browsers and Node. `VeilgateTunnel` sends your requests through a second
layer of encryption between the browser and your server, inside the existing HTTPS connection: a
hybrid post-quantum key exchange (ML-KEM combined with a classical curve), then AES-256-GCM
records. Method, path, query string, headers and body all travel inside the record.

It needs a Veilgate server on the other end:
[`@veilgate-io/server`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server) (Node: http, Express, Fastify),
[`@veilgate-io/nestjs`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/nestjs),
[veilgate-java](https://github.com/veilgate-io/veilgate-java) (Spring WebFlux, Spring Cloud Gateway, Spring MVC, Servlet) or
[veilgate-go](https://github.com/veilgate-io/veilgate-go) (standalone proxy for nginx, Apache, Caddy, HAProxy).

## Install

```sh
npm install @veilgate-io/client
```

## Minimal example

```js
import { VeilgateTunnel } from '@veilgate-io/client';

const api = new VeilgateTunnel({
  baseUrl: '/pq',                                          // where the server answers /open and /call
  getToken: () => sessionStorage.getItem('veilgateToken'), // the shared access token
});

const me = await api.get('/api/users/me');                          // parsed body; throws on non-2xx
await api.post('/api/payments', { amount: 1200 }, {
  headers: { Authorization: `Bearer ${jwt}` },                      // encrypted with the rest of the request
});
const { status, body } = await api.call('GET', '/api/orders/7');    // never throws on an HTTP status
```

The first call performs the handshake. Later calls, including concurrent ones, reuse that
session. When the server no longer knows the session (restart, expiry), the client performs a new
handshake and repeats the call on its own.

## Options

`new VeilgateTunnel(options)`

| Option | Type | Default | |
|---|---|---|---|
| `getToken` | `() => string` | required unless `enabled: false` | Returns the shared access token. Called at each handshake. It must return the string directly, not a promise. |
| `baseUrl` | `string` | `''` | Prefix of the tunnel endpoints: requests go to `{baseUrl}{openPath}` and `{baseUrl}{callPath}`. The servers default to `/pq`, so this is usually `'/pq'` or `'https://api.example.com/pq'`. |
| `openPath` | `string` | `'/open'` | Path segment of the handshake endpoint, appended to `baseUrl`. Must match the server's `openPath`. |
| `callPath` | `string` | `'/call'` | Path segment of the encrypted-record endpoint, appended to `baseUrl`. Must match the server's `callPath`. |
| `sessionHeader` | `string` | none | By default the session id is the first 16 bytes of each call body and no header is added. Set a name only when the server is configured with the same `sessionHeader`. |
| `credentials` | `'omit' \| 'same-origin' \| 'include'` | the browser's default | `credentials` of the requests the tunnel makes. `'omit'` keeps cookies off them; send what your server needs in `headers` instead. |
| `fields` | object | field names unchanged | Renames the handshake JSON fields (a partial map merged over the defaults): `v`, `suites`, `pk` in the request, `suite`, `sid`, `ct` in the response (and `suite` in the 426 body). Must match the server's `fields`. |
| `suites` | `string[]` | `['hybrid-768', 'hybrid-1024']` | Cipher suites this client allows, most preferred first. The client never moves to a suite outside this list. |
| `only` | `string[]` | every path | Path patterns to send through the tunnel. Everything else goes out as an ordinary request. `*` is one path segment, `**` any depth; `'/auth/**'` also matches `/auth`. The query string is ignored when matching. |
| `plainBaseUrl` | `string` | `''` | Prefix for requests that do not go through the tunnel (paths outside `only`, or all of them with `enabled: false`). |
| `enabled` | `boolean` | `true` | `false` turns the tunnel off: no handshake, every call is an ordinary request to `{plainBaseUrl}{path}` with the same return shape. |
| `transport` | `fetch`-compatible function | global `fetch` | Used for every request the tunnel makes. For tests, custom agents or extra `fetch` options. |
| `pad` | `number` | `256` | Pads each request record to a multiple of this many bytes, so the length of a record does not tell requests apart. `0` turns it off. The server pads its responses on its own. |
| `wsPath` | `string` | `'/ws'` | Path segment of the WebSocket endpoint, appended to `baseUrl`. Must match the server's `wsPath`. |
| `WebSocket` | constructor | global `WebSocket` | WebSocket implementation used by `webSocket()`. Browsers and Node 22+ have one. |

Cipher suites:

| Suite | Key exchange | NIST level |
|---|---|---|
| `hybrid-768` | ML-KEM-768 + X25519 (X-Wing) | 3 |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 |

## What is visible from outside

Both the handshake and every call are binary bodies of padded length. The handshake is sealed with
a key derived from the token, so it shows no field name, no suite id and no public key; a call is
the session id (16 random bytes) followed by a record. There is no Veilgate header. What remains
visible is the two paths, which `openPath` and `callPath` rename (give the client and the server
the same values), the size and timing of the requests, and the headers the browser adds on its
own (`Cookie`, `User-Agent`, `Origin`).

The person using the page can still read their own traffic in the page itself: the keys are in
its memory. Veilgate makes the Network tab useless for that; it cannot stop a debugger.

## Methods

| Member | |
|---|---|
| `fetch(input, init?)` | The standard `fetch`, through the tunnel: same arguments, resolves to a standard `Response`. Paths outside `only` go out as ordinary requests. |
| `install()` | Routes the page's existing `fetch`, axios and `XMLHttpRequest` calls through the tunnel without changing them. Returns a function that undoes it. See [Existing code](#existing-code-fetch-and-axios). |
| `call(method, path, body?, { headers, signal }?)` | Resolves to `{ status, body, headers }` whatever the status. `headers` are the response headers of your server, with lower-case names. |
| `request(method, path, { headers, body, signal, onUpload, onDownload }?)` | The low-level call: resolves to `{ status, headers, bytes }` with the body as bytes, and reports progress. |
| `json(method, path, body?, { headers }?)` | Resolves to the body. Rejects with `VeilgateError` on a non-2xx status. |
| `get(path, opts?)`, `del(path, opts?)`, `post(path, body?, opts?)`, `put(path, body?, opts?)`, `patch(path, body?, opts?)` | Shorthands for `json`. |
| `status` | `{ suite, level, since }` once a handshake has completed, otherwise `null`. |
| `tunnels(path)` | Whether a request for this path goes through the tunnel. |
| `reset()` | Drops the session keys. Call it on logout, or when the token changes. |
| `connect()` | Performs the handshake now instead of on the first call, for example while the page loads. |
| `webSocket(path, { protocols, headers }?)` | Opens a WebSocket to your server through the tunnel. See [WebSockets](#websockets). |

`path` is the path and query string as your server sees it, for example `/api/orders?page=2`.

A request body is a JSON value, or bytes: a `FormData`, `Blob`, `File`, `URLSearchParams`,
`ArrayBuffer` or typed array is sent as it is, and your server receives the same multipart form or
file it would receive from an ordinary request. With `call()` a response body comes back as parsed
JSON, as a string for text, as a `Uint8Array` for anything else (an image, a PDF, a zip), and as
`undefined` when it was empty. Response headers travel inside the encrypted record.

Each request and each response is one encrypted record, held in memory whole on both sides. The
server accepts requests up to its `maxBodySize` (1 MiB unless raised), so raise that for uploads.
Responses that never end (server-sent events) do not fit; use a [WebSocket](#websockets) or leave
that path outside `only`.

## Existing code: fetch and axios

```js
const tunnel = new VeilgateTunnel({ baseUrl: '/pq', getToken, only: ['/api/**'] });
tunnel.install();

// Nothing below changes.
const users = await fetch('/api/users').then((r) => r.json());
await axios.post('/api/upload', formData, { onUploadProgress: (e) => bar.value = e.loaded / e.total });
```

`install()` replaces the global `fetch` and `XMLHttpRequest` with versions that send a request
through the tunnel when its path matches `only` (every same-origin path without `only`) and leave
every other request alone. axios, and any library built on one of the two, follows. Upload and
download progress events report the encrypted bytes as they cross the network.

Call it once, before the first request, and before code that keeps its own reference to `fetch`.

What it cannot reach, because the browser makes these requests itself: `<img src>`, `<a href>`
downloads, form submissions, `navigator.sendBeacon`, and synchronous `XMLHttpRequest`. On a path
the server protects they are refused (403). Load such a file with `fetch` and show it from a blob
URL instead:

```js
img.src = URL.createObjectURL(await (await fetch('/api/photo/7')).blob());
```

## WebSockets

```js
const socket = tunnel.webSocket('/chat?room=1', { headers: { Authorization: `Bearer ${jwt}` } });
socket.onopen = () => socket.send('hello');
socket.onmessage = (event) => console.log(event.data);     // string, or ArrayBuffer for binary
socket.onclose = (event) => console.log(event.code, event.reason);
```

The result is used like a browser `WebSocket` (`send`, `close`, `readyState`, `protocol`, the four
events). The path, the headers, the subprotocols and every message are encrypted with keys of the
session; from outside there is one WebSocket to `{baseUrl}/ws` that carries binary records of
padded length. The server must serve that endpoint: Spring servers do so by themselves, a Node
server calls `attachWebSocket` (see `@veilgate-io/server`).

## Tunnel only some paths

```js
const api = new VeilgateTunnel({
  baseUrl: '/pq',
  getToken,
  only: ['/api/auth/**', '/api/payments/**', '/api/users/*/card'],
});

await api.get('/api/catalog');               // ordinary request, no handshake
await api.post('/api/auth/login', creds);    // through the tunnel
```

Both kinds of call return the same shape. Give the server the same patterns as its protected
paths (`protectedPaths` in `@veilgate-io/server`) and it refuses those paths outside the tunnel.

## Errors

`call()` rejects only when the tunnel itself fails; a 404 or 500 from your server is a normal
result with that `status`. `json()` and the shorthands also reject on a non-2xx status. The
rejection is a `VeilgateError` with `status` and `code`:

| `code` | `status` | Meaning |
|---|---|---|
| `unauthorized` | 401 | The server did not accept the token (reported by the handshake, before any call is sent), or a request was altered on the way. The session is dropped. |
| `locked` | 429 | The server has locked this client out after repeated failures. |
| `rate_limited` | 429 | Too many handshakes from this client address. Try again later. |
| `suite_required` | 426 | The server requires a suite that is not in `suites`. |
| `negotiation` | 400 | Suite negotiation did not settle. |
| `handshake` | status of `/open` | The handshake failed, for example no Veilgate server at `baseUrl` (404) or a malformed reply. |
| `decrypt` | 502 | The response did not authenticate. It may have been altered on the way. |
| `http` | status of your server's response | Only from `json()` and the shorthands: a non-2xx response. `message` is the body's `error` field when there is one. |
| other | status of `/call` | An error code from the server passed through, such as `too_large` (413). |

A session the server has forgotten and a rejected counter are retried up to twice before they
surface. Network failures are not wrapped: whatever `transport` rejects with (a `TypeError` from
`fetch`) reaches the caller. The constructor throws a plain `Error` when `getToken` is missing or
`suites` has no known suite, and the first call throws one when WebCrypto is unavailable (a page
that is not served over HTTPS or from localhost).

A wrong token is refused at the handshake: the handshake is sealed with a key derived from the
token, and the server answers only a handshake it can open.

## Turning it off per environment

With `enabled: false` the same code runs without Veilgate: no handshake, every call is an ordinary
request, and `getToken` is not needed.

```js
// Vite
const api = new VeilgateTunnel({
  enabled: import.meta.env.VITE_VEILGATE_ENABLED !== 'false',
  baseUrl: '/pq',
  getToken: () => sessionStorage.getItem('veilgateToken'),
});
```

```js
// Node
const api = new VeilgateTunnel({
  enabled: process.env.VEILGATE_ENABLED !== 'false',
  baseUrl: 'https://api.example.com/pq',
  plainBaseUrl: 'https://api.example.com',
  getToken: () => process.env.VEILGATE_TOKEN,
});
```

Turn it off on the server in the same environment (`enabled: false` there too). A client with the
tunnel off cannot reach paths the server protects.

Ordinary requests are made with `transport(url, { method, headers, body })` and nothing else. If
they need other `fetch` options, such as cookies on a cross-origin request, wrap it:

```js
transport: (url, init) => fetch(url, { ...init, credentials: 'include' }),
```

## Security notes

- The token is a shared secret that gates the tunnel. It is never sent; it seals the handshake and
  salts the key derivation, so a client with a different token gets no session. Anyone who has
  the token can open a tunnel, so treat it as a credential.
- Generate the token: at least 16 random bytes (128 bits), for example
  `openssl rand -base64 32`. It is not a password. Someone who records one handshake can test
  guesses against it offline, and only a token that cannot be guessed makes that pointless.
- A token that ships inside a public JavaScript bundle is known to everyone who can load the page.
  Recorded traffic stays unreadable to an attacker who only listens, because the session keys
  also depend on the key exchange, but such a token keeps nobody out.
- The token is not user authentication. Send your usual credentials (for example an
  `Authorization` header) with each call; they travel inside the tunnel.
- HTTPS is still required. Veilgate is a second layer under TLS, not a replacement: your
  JavaScript is delivered over TLS, and browsers expose WebCrypto only in a secure context.
- Session keys live in memory only. They are gone on `reset()`, on a 401 from the server and when
  the page is closed. Every handshake produces new keys.
- Requests outside `only`, and all requests with `enabled: false`, are protected by TLS alone.

## Browser support and Node version

- Browsers: current versions of Chrome, Edge, Firefox and Safari. The page must be a secure
  context (HTTPS or localhost). The package is untranspiled ES2022 with `BigInt`; it has no build
  step of its own, so older targets are a matter for your bundler.
- Node: 20.19 or later (global `fetch` and WebCrypto).
- ES modules only. TypeScript typings are included.
- One runtime dependency besides `@veilgate-io/core`:
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).

## License

[Apache License 2.0](./LICENSE)
