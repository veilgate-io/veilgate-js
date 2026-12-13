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
| `basePath` | `string` | `'/pq'` | The tunnel endpoints are `{basePath}/hello` and `{basePath}/call`. |
| `minLevel` | `3 \| 5` | `3` | Minimum NIST level a client must negotiate. `3` accepts `hybrid-768` and `hybrid-1024`; `5` accepts only `hybrid-1024`. |
| `protectedPaths` | `string[]` | none | Path patterns answered only through the tunnel; a direct request gets `403`. `*` is one path segment, `**` any depth; `'/auth/**'` also matches `/auth`. |
| `store` | object | `new MemorySessionStore()` | Where sessions and failure counters live. See [Running more than one instance](#running-more-than-one-instance). |
| `sessionTtlMs` | `number` | `86400000` (24 h) | Idle lifetime of a session. Each accepted request renews it. |
| `pendingTtlMs` | `number` | `60000` (60 s) | Lifetime of a session that has completed the handshake but not yet sent a valid request. |
| `seenMax` | `number` | `1024` | Request counters remembered per session to detect replays. |
| `maxBodySize` | `number` | `1048576` (1 MiB) | Largest request accepted through the tunnel, in bytes. |
| `lockout` | `{ maxFailures?, durationMs? }` | `{ maxFailures: 10, durationMs: 900000 }` | Requests that fail to decrypt, per client, before that client gets `429`; the count starts over after `durationMs`. `maxFailures: 0` turns the lockout off. |
| `cors` | `{ allowedOrigins?, allowCredentials? }` | no CORS headers | CORS for the two tunnel endpoints only. `allowedOrigins` is a list of exact origins, or `['*']`. |
| `clientKey` | `(req) => string` | socket address (`request.ip` on Fastify) | Identifies a client for the lockout. `req` is the Node `IncomingMessage`. |

Exports: `veilgate(options)`, `withVeilgate(options, handler)`, `veilgateFastify`,
`attachFastify(fastify, options)`, `VeilgateEngine`, `MemorySessionStore`. The middleware returned
by `veilgate()` exposes its engine as `.engine`. TypeScript typings are included.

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

Bodies are JSON or text and are buffered whole. Binary responses, streaming and server-sent events
do not fit through the tunnel. The client receives the status and body of the response, not its
headers.

## Error behaviour

Errors of the tunnel itself are plain JSON `{ "error": "<code>" }` with `Cache-Control: no-store`:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | Malformed handshake (version, suite list, public key length), or a record too short to be one. |
| 401 | `pq_session` | Unknown or expired session. The client performs a new handshake and retries on its own. |
| 401 | `unauthorized` | The record did not decrypt: the client's token differs, or the record was altered. Counts toward the lockout. |
| 403 | `tunnel_required` | A path in `protectedPaths` was requested outside the tunnel. |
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

With `enabled: false` the adapter is a no-op: `{basePath}/hello` and `{basePath}/call` are not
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
