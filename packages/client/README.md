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
  baseUrl: '/pq',                                          // where the server answers /hello and /call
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
| `baseUrl` | `string` | `''` | Prefix of the tunnel endpoints: requests go to `{baseUrl}/hello` and `{baseUrl}/call`. The servers default to `/pq`, so this is usually `'/pq'` or `'https://api.example.com/pq'`. |
| `suites` | `string[]` | `['hybrid-768', 'hybrid-1024']` | Cipher suites this client allows, most preferred first. The client never moves to a suite outside this list. |
| `only` | `string[]` | every path | Path patterns to send through the tunnel. Everything else goes out as an ordinary request. `*` is one path segment, `**` any depth; `'/auth/**'` also matches `/auth`. The query string is ignored when matching. |
| `plainBaseUrl` | `string` | `''` | Prefix for requests that do not go through the tunnel (paths outside `only`, or all of them with `enabled: false`). |
| `enabled` | `boolean` | `true` | `false` turns the tunnel off: no handshake, every call is an ordinary request to `{plainBaseUrl}{path}` with the same return shape. |
| `transport` | `fetch`-compatible function | global `fetch` | Used for every request the tunnel makes. For tests, custom agents or extra `fetch` options. |

Cipher suites:

| Suite | Key exchange | NIST level |
|---|---|---|
| `hybrid-768` | ML-KEM-768 + X25519 (X-Wing) | 3 |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 |

## Methods

| Member | |
|---|---|
| `call(method, path, body?, { headers }?)` | Resolves to `{ status, body }` whatever the status. |
| `json(method, path, body?, { headers }?)` | Resolves to the body. Rejects with `VeilgateError` on a non-2xx status. |
| `get(path, opts?)`, `del(path, opts?)`, `post(path, body?, opts?)`, `put(path, body?, opts?)`, `patch(path, body?, opts?)` | Shorthands for `json`. |
| `status` | `{ suite, level, since }` once a handshake has completed, otherwise `null`. |
| `tunnels(path)` | Whether a request for this path goes through the tunnel. |
| `reset()` | Drops the session keys. Call it on logout, or when the token changes. |

`path` is the path and query string as your server sees it, for example `/api/orders?page=2`.

Request bodies are JSON values. A response body comes back as parsed JSON, as a string when the
response was not JSON, and as `undefined` when it was empty. Response headers are not returned.
Each request and response is buffered whole, so streaming, file uploads and binary downloads do
not fit; keep those on ordinary requests.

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
| `unauthorized` | 401 | The server could not open the request: the token differs from the server's, or the request was altered on the way. The session is dropped. |
| `locked` | 429 | The server has locked this client out after repeated failures. |
| `suite_required` | 426 | The server requires a suite that is not in `suites`. |
| `negotiation` | 400 | Suite negotiation did not settle. |
| `handshake` | status of `/hello` | The handshake failed, for example no Veilgate server at `baseUrl` (404) or a malformed reply. |
| `decrypt` | 502 | The response did not authenticate. It may have been altered on the way. |
| `http` | status of your server's response | Only from `json()` and the shorthands: a non-2xx response. `message` is the body's `error` field when there is one. |
| other | status of `/call` | An error code from the server passed through, such as `too_large` (413). |

A session the server has forgotten and a rejected counter are retried up to twice before they
surface. Network failures are not wrapped: whatever `transport` rejects with (a `TypeError` from
`fetch`) reaches the caller. The constructor throws a plain `Error` when `getToken` is missing or
`suites` has no known suite, and the first call throws one when WebCrypto is unavailable (a page
that is not served over HTTPS or from localhost).

A wrong token shows up on the first call, not at the handshake: the handshake does not carry the
token.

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

- The token is a shared secret that gates the tunnel. It is never sent; it salts the key
  derivation, so a client with a different token derives different keys and its requests do not
  open. Anyone who has the token can open a tunnel, so treat it as a credential.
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
