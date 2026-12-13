# @veilgate-io/server

The Veilgate server side for Node. It answers the handshake, decrypts each request that arrives
through the tunnel and hands it to your application as an ordinary request, then encrypts whatever
your application responds. Routes, body parsers, guards and handlers need no changes.

Adapters for `node:http`, Express / Connect and Fastify are included. For NestJS use
[`@veilgate-io/nestjs`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/nestjs). The
client is [`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/client).

## Install

```sh
npm install @veilgate-io/server
```

## Minimal examples

Express (or anything that takes `(req, res, next)` middleware):

```js
import express from 'express';
import { veilgate } from '@veilgate-io/server';

const app = express();
app.use(veilgate({ token: process.env.VEILGATE_TOKEN }));   // before your routes
app.use(express.json());
app.get('/api/users/me', (req, res) => res.json({ id: 7 }));
app.listen(3000);
```

The middleware works before or after a body parser; it must come before the routes.

Fastify:

```js
import Fastify from 'fastify';
import { veilgateFastify } from '@veilgate-io/server';

const app = Fastify();
await app.register(veilgateFastify, { token: process.env.VEILGATE_TOKEN });   // before your routes
app.get('/api/users/me', async () => ({ id: 7 }));
await app.listen({ port: 3000 });
```

Plain `node:http`:

```js
import { createServer } from 'node:http';
import { withVeilgate } from '@veilgate-io/server';

createServer(withVeilgate({ token: process.env.VEILGATE_TOKEN }, (req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ path: req.url }));
})).listen(3000);
```

With the default `basePath` the client is configured with `baseUrl: '/pq'`.

## Options

The same options object is accepted by `veilgate()`, `withVeilgate()`, `veilgateFastify`,
`attachFastify()` and `new VeilgateEngine()`.

| Option | Type | Default | |
|---|---|---|---|
| `token` | `string` | required (or `getToken`) unless `enabled: false` | The shared access token. Never sent over the wire; it salts the key derivation. |
| `getToken` | `() => string \| Promise<string>` | | Instead of `token`, for example to read it from a secret manager. Called at each handshake. |
| `enabled` | `boolean` | `true` | `false` makes the adapter do nothing: no tunnel endpoints, `protectedPaths` not enforced. |
| `basePath` | `string` | `'/pq'` | Prefix of the tunnel endpoints: they are `{basePath}{openPath}` and `{basePath}{callPath}`. |
| `openPath` | `string` | `'/open'` | Path segment of the handshake endpoint, appended to `basePath`. Must match the client's `openPath`. |
| `callPath` | `string` | `'/call'` | Path segment of the encrypted-record endpoint, appended to `basePath`. Must match the client's `callPath`. |
| `sessionHeader` | `string` | none | By default the session id is the first 16 bytes of each call body and there is no header. Set a name to read it from that request header instead; the client must be given the same name. |
| `errorCodes` | `boolean` | `true` | `false` answers the tunnel's own errors with the status and an empty body, so nothing names the error. The client works from the status. |
| `inheritHeaders` | `boolean` | `true` | `false` gives your application only `Host` and the headers the client sent inside the tunnel. Cookies and every other header of the outer request are dropped. |
| `compress` | `string[]` | none | Path patterns whose responses are compressed before they are encrypted. See [Compression](#compression). |
| `fields` | object | field names unchanged | Renames the handshake JSON fields (a partial map merged over the defaults): `v`, `suites`, `pk` in the request, `suite`, `sid`, `ct` in the response (and `suite` in the 426 body). Must match the client's `fields`. |
| `minLevel` | `3 \| 5` | `3` | Minimum NIST level a client must negotiate. `3` accepts `hybrid-768` and `hybrid-1024`; `5` accepts only `hybrid-1024`. |
| `protectedPaths` | `string[]` | none | Path patterns answered only through the tunnel; a direct request gets `403`. `*` is one path segment, `**` any depth; `'/auth/**'` also matches `/auth`. |
| `store` | object | `new MemorySessionStore()` | Where sessions and failure counters live. See [Running more than one instance](#running-more-than-one-instance). |
| `sessionTtlMs` | `number` | `86400000` (24 h) | Idle lifetime of a session. Each accepted request renews it. |
| `pendingTtlMs` | `number` | `60000` (60 s) | Lifetime of a session that has completed the handshake but not yet sent a valid request. |
| `seenMax` | `number` | `1024` | Request counters remembered per session to detect replays. |
| `maxBodySize` | `number` | `1048576` (1 MiB) | Largest request accepted through the tunnel, in bytes. Raise it for file uploads; each request is held in memory once. |
| `lockout` | `{ maxFailures?, durationMs? }` | `{ maxFailures: 10, durationMs: 900000 }` | Requests that fail to decrypt, per client, before that client gets `429`; the count starts over after `durationMs`. `maxFailures: 0` turns the lockout off. |
| `cors` | `{ allowedOrigins?, allowCredentials? }` | no CORS headers | CORS for the two tunnel endpoints only. `allowedOrigins` is a list of exact origins, or `['*']`. |
| `clientKey` | `(req) => string` | socket address (`request.ip` on Fastify) | Identifies a client for the lockout. `req` is the Node `IncomingMessage`. |
| `previousTokens` | `string[]` or a function returning them | none | Tokens still accepted while clients move to a new one, newest first. At most four. See [Rotating the token](#rotating-the-token). |
| `handshakeLimit` | `{ max?, windowMs? }` | `{ max: 120, windowMs: 60000 }` | Handshakes answered per client before `429 rate_limited`. A handshake costs a key operation. `max: 0` turns the limit off. Counted in memory, per process. |
| `pad` | `number` | `256` | Pads each response record to a multiple of this many bytes. `0` turns it off. |
| `outerHeaders` | `string[]` | `['set-cookie']` | Response headers of your application left on the outer response. Every other header travels inside the record. A browser stores a cookie only from a real header, hence the default; use `[]` when you do not use cookies. |
| `wsPath` | `string` | `'/ws'` | Path segment of the WebSocket endpoint served by `attachWebSocket()`, appended to `basePath`. |

Exports: `veilgate(options)`, `withVeilgate(options, handler)`, `veilgateFastify`,
`attachFastify(fastify, options)`, `attachWebSocket(server, target, options?)`, `VeilgateEngine`,
`MemorySessionStore`. The middleware returned
by `veilgate()` exposes its engine as `.engine`. TypeScript typings are included.

`openPath`, `callPath`, `sessionHeader` and `fields` change names on the wire; configure the
client and the server alike. Since 0.3 the handshake is sealed with a key derived from the token and
the session id travels in the call body, so an observer sees two paths and binary bodies of padded
length: no field name, no suite id, no Veilgate header. Renaming the paths removes the last fixed
string. None of this replaces the token or TLS. The error key and the error-code strings (`suite_required`, `pq_session`, and so on) are not
renamed.

## Rotating the token

```js
veilgate({ token: process.env.VEILGATE_TOKEN, previousTokens: [process.env.VEILGATE_OLD_TOKEN] });
```

Set the new token, list the old one as previous, move the clients to the new token, then remove
the old one. Meanwhile clients with either token are served: the first request of a session shows
which token the client holds. Use tokens of at least 128 random bits.

## WebSockets

```js
import { createServer } from 'node:http';
import { veilgate, attachWebSocket } from '@veilgate-io/server';

const tunnel = veilgate({ token: process.env.VEILGATE_TOKEN });
const server = createServer(app.use(tunnel));
await attachWebSocket(server, tunnel);     // Fastify: fastify.server, NestJS: app.getHttpServer()
server.listen(3000);
```

`attachWebSocket` serves `{basePath}/ws`. For each connection the client names the WebSocket it
wants; the relay opens that one on your application (by default on this same server over loopback,
or at `{ upstream: 'ws://127.0.0.1:4000' }`) and passes messages both ways, sealed on the outside
and plain on the inside. Your own WebSocket server needs no changes. It needs the `ws` package
(`npm install ws`). `protectedPaths` is not enforced for WebSocket upgrades in Node: refuse
plaintext upgrades in your own WebSocket server if you need that.

## How a request is handled

- **Express, Connect, `node:http`.** The request to `{basePath}/call` is rewritten in place:
  `req.method`, `req.url`, `req.headers` and the body become those of the inner request, and
  `next()` runs. Headers of the outer request that the inner request does not set, such as
  `Cookie`, are kept. `req.body` holds the parsed JSON body, and the raw body can still be read
  from the stream. The response your code writes is buffered and sent back as one encrypted
  record.
- **Fastify.** The tunnel endpoints are ordinary routes. The inner request is replayed with
  `fastify.inject()`, so it runs the full lifecycle (hooks, validation, handlers). The plugin is
  not encapsulated: its hook and routes apply to the instance it is registered on. If your code
  registers its own parser for `application/octet-stream`, it must yield a `Buffer`.

On the wire, every answer to `{basePath}/call` that carries a record has status `200` and content
type `application/octet-stream`; the status your application set is inside the record.

Every request and every response is buffered whole and travels as one record. JSON, text and
bytes (files, images, multipart forms) all fit; a response that never ends (server-sent events)
does not. The client receives the status, the headers and the body of the response.

## Files and other bodies

A request body arrives the way the client sent it. JSON arrives as JSON. A `FormData`, a file or
any other bytes arrive byte for byte with their `Content-Type`, so multer, `@fastify/multipart`
and `express.raw()` work as they do on an ordinary request. A response is carried by its
`Content-Type`: JSON as JSON, text as text, everything else as the bytes it is.

Each request and each response is one record, held in memory. Raise `maxBodySize` to the largest
upload you accept.

## Compression

Encrypted bytes do not compress, so the usual gzip of your server or proxy does nothing for
tunnelled responses. `compress: ['/api/catalog/**']` compresses the responses of those paths
before they are encrypted, for clients that can read them (the Veilgate client can).

Do not list a path whose response contains both a secret and something the caller can choose,
such as a page that echoes a query parameter next to a session token. The size of a compressed
response then leaks the secret a little with every request (the BREACH attack). Lists, catalogues
and other responses without secrets are safe.

## Error behaviour

Errors of the tunnel itself are plain JSON `{ "error": "<code>" }` with `Cache-Control: no-store`:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | Malformed handshake (version, suite list, public key length), or a record too short to be one. |
| 401 | `unauthorized` | The handshake did not open: the client's token differs from the server's. Or a record did not decrypt: it was altered. Counts toward the lockout. |
| 401 | `pq_session` | Unknown or expired session. The client performs a new handshake and retries on its own. |
| 403 | none | A path in `protectedPaths` was requested outside the tunnel. The answer has no body. |
| 405 | `method_not_allowed` | A tunnel endpoint was called with a method other than `POST` or `OPTIONS` (Fastify answers its usual 404). |
| 409 | `pq_replay` | A request counter was seen before. |
| 413 | `too_large` | The request is larger than `maxBodySize` (on Fastify, its own body-limit error). |
| 426 | `suite_required` | The client's first choice of suite is not acceptable; the body names the `suite` to use. Clients renegotiate on their own. |
| 429 | `locked` | The client is locked out. |

Everything your application answers, including its own 404 and 500 responses, travels inside the
tunnel and reaches the client as that status. A request that decrypts but is not a valid request
(unknown method, path not starting with a single `/`) is answered with `400` inside the tunnel.

If the middleware itself throws, for example because the store is unreachable, Express receives
the error through `next(err)`; under `withVeilgate` the answer is `500 { "error": "veilgate_error" }`.

The constructor throws when neither `token` nor `getToken` is set (and `enabled` is not `false`),
or when `minLevel` excludes every suite.

## Turning it off per environment

```js
app.use(veilgate({
  enabled: process.env.VEILGATE_ENABLED !== 'false',
  token: process.env.VEILGATE_TOKEN,
  protectedPaths: ['/api/auth/**'],
}));
```

With `enabled: false` the adapter is a no-op: `{basePath}/open` and `{basePath}/call` are not
served, protected paths are reachable directly, and `token` is not needed. Set `enabled: false` on
the client in the same environment so that it sends ordinary requests.

## Security notes

- **The token is a shared secret that gates the tunnel.** Whoever has it can open a tunnel. Keep
  it out of source control, give it enough entropy (32 random bytes, for example), and rotate it
  like any credential. It is not user authentication: keep your login and authorization.
- **HTTPS is still required.** Veilgate is a second layer under TLS, not a replacement. Browsers
  expose WebCrypto only in a secure context, and the page's JavaScript is delivered over TLS.
- **Protect what must not travel in plaintext.** Without `protectedPaths`, every route stays
  reachable by ordinary requests as well as through the tunnel.
- **Behind a reverse proxy, set `clientKey`.** The default lockout key is the socket address,
  which is the proxy's address for every client, so one client's failures would lock out all of
  them. Derive the key from a header your proxy sets, or on Fastify configure `trustProxy`.
- **CORS.** When the page is served from another origin than the server, list that origin in
  `cors.allowedOrigins`. The setting covers only the two tunnel endpoints; the browser makes no
  other cross-origin request for a call that goes through the tunnel.
- Sessions hold symmetric keys. With the default store they exist only in process memory and are
  gone on restart; clients then perform a new handshake.

## Running more than one instance

`MemorySessionStore` keeps sessions in the memory of one process. It is correct for a single
instance, or for several instances behind a load balancer with sticky sessions (the handshake and
all later requests of a client must reach the same instance). Lockout counters are per instance
as well.

For a cluster without sticky sessions, pass your own `store` backed by shared storage. It is an
object with these methods, each of which may return a promise:

| Method | Returns | |
|---|---|---|
| `create(sid, data, pendingTtlMs)` | | Store a new session that expires after `pendingTtlMs`. `data` is `{ suite, c2s, s2c, chan, authenticated }`; `c2s`, `s2c` and `chan` are 32-byte `Buffer`s. |
| `find(sid)` | `data \| null` | The session, or `null` when unknown or expired. |
| `acceptCounter(sid, counter, seenMax, idleTtlMs)` | `boolean` | `false` when the counter was already seen or the session is gone. Otherwise remember the counter, set `authenticated` to `true`, extend the lifetime to `idleTtlMs` from now, and return `true`. Must be atomic per session. |
| `nextOutCounter(sid)` | `number \| null` | The next response counter of the session: 1, 2, 3 and so on, never reused. `null` when the session is gone. Must be atomic. |
| `delete(sid)` | | Remove the session. |
| `recordFailure(key, windowMs)` | `number` | Count one failure for a client key; the count starts over `windowMs` after the first failure. |
| `failures(key)` | `number` | Failures currently counted for the key. |

The stored `c2s` and `s2c` values are the session's encryption keys: the shared storage must be
as well protected as the server itself.

```js
import { veilgate } from '@veilgate-io/server';
import { RedisSessionStore } from './redis-session-store.js';   // your implementation of the table above

app.use(veilgate({ token: process.env.VEILGATE_TOKEN, store: new RedisSessionStore(redis) }));
```

## Writing another adapter

`VeilgateEngine` is the protocol without a web framework: `hello(body, clientKey)` answers the
handshake, `open(sessionId, record, clientKey)` turns a record into `{ method, path, headers, body }`,
and `seal(ctx, status, body)` builds the response record. The adapters in this package are thin
wrappers around those three calls.

## Requirements

- Node 20.19 or later. ES modules only.
- Tested with Express 5 and Fastify 5. Neither is a dependency; install the one you use.

## License

[Apache License 2.0](./LICENSE)
