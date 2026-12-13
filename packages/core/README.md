# @veilgate-io/core

The parts of the Veilgate protocol that the client and the Node server share: the cipher suites,
the key derivation, the AES-256-GCM record format and the path patterns. Pure functions on
`Uint8Array`, using WebCrypto; no DOM and no network access.

Most applications do not install this package directly. Use
[`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/client) in the browser and
[`@veilgate-io/server`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server) or
[`@veilgate-io/nestjs`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/nestjs) on the server.
It is useful on its own when you write another client or test an implementation of the
[protocol](https://github.com/veilgate-io/spec).

## Install

```sh
npm install @veilgate-io/core
```

## Minimal example

The client side of one exchange:

```js
import { SUITES, VERSION, AAD_OPEN, AAD_OPENED, ENVELOPE_NONCE, openKeys, sealEnvelope, openEnvelope,
  deriveKeys, sealRequest, openResponse, concat, utf8, fromUtf8, toB64, fromB64 } from '@veilgate-io/core';

const suite = SUITES['hybrid-768'];
const { publicKey, secretKey } = suite.kem.keygen();

// Handshake: send the public key, receive the KEM ciphertext and a session id. Both messages
// travel in an envelope sealed with a key derived from the token.
const envelope = await openKeys(token);
const request = await sealEnvelope(envelope.c2s, AAD_OPEN,
  utf8(JSON.stringify({ v: VERSION, suites: [suite.id], pk: toB64(publicKey) })));
const answer = await fetch('/pq/open', { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: request });
const hello = JSON.parse(fromUtf8(await openEnvelope(envelope.s2c,
  concat(AAD_OPENED, request.subarray(0, ENVELOPE_NONCE)), new Uint8Array(await answer.arrayBuffer()))));

const ct = fromB64(hello.ct);
const shared = suite.kem.decapsulate(ct, secretKey);
const keys = await deriveKeys(suite, shared, token, publicKey, ct);

// One request record, and the response record that answers it.
const counter = 1;
const record = await sealRequest(keys, counter, { m: 'GET', p: '/api/users/me', h: { authorization: 'Bearer …' } });
const res = await fetch('/pq/call', {
  method: 'POST',
  headers: { 'Content-Type': 'application/octet-stream' },
  body: concat(fromB64(hello.sid.replace(/-/g, '+').replace(/_/g, '/')), record),   // the 16 bytes of the session id, then the record
});
const { s: status, b: body } = await openResponse(keys, counter, new Uint8Array(await res.arrayBuffer()));
```

`@veilgate-io/client` does this for you, with suite negotiation, retries and error handling.

## API

There are no options; the package is a set of constants and functions.

Suites:

| Export | |
|---|---|
| `VERSION` | Protocol version, `2`. |
| `SUITES` | The suites by id. Each is `{ id, kem, level, label, publicKey, cipherText }`: the KEM (`keygen`, `encapsulate`, `decapsulate`), the NIST level, the key-derivation label and the public key and ciphertext lengths in bytes. |
| `DEFAULT_SUITES` | `['hybrid-768', 'hybrid-1024']` |
| `suiteByLevel(minLevel)` | The suites at or above a NIST level, weakest first. |

| Suite | Key exchange | NIST level | Public key | Ciphertext |
|---|---|---|---|---|
| `hybrid-768` | ML-KEM-768 + X25519 (X-Wing) | 3 | 1216 bytes | 1120 bytes |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 | 1665 bytes | 1665 bytes |

Keys and records:

| Export | |
|---|---|
| `deriveKeys(suite, sharedSecret, token, publicKey, cipherText)` | Resolves to `{ c2s, s2c, chan }`: HKDF-SHA-256 over the KEM shared secret, salted with the SHA-256 of the token, bound to the suite label and to the public key and ciphertext of the handshake. `c2s` and `s2c` are non-extractable AES-256-GCM `CryptoKey`s; `chan` is 32 bytes. |
| `sealRequest(keys, counter, { m, p, b, h })` | A request record: the 8-byte big-endian counter, then the encrypted JSON message (method, path, body, headers) with its 16-byte tag. |
| `openResponse(keys, requestCounter, record)` | Opens a response record and resolves to `{ s, b }` (status, body). Rejects when the record does not authenticate or answers a different request. |
| `seal(key, counter, aad, plaintext)`, `openRaw(key, counter, aad, data)` | The underlying AES-256-GCM calls. The nonce is derived from the counter, so a counter must never be used twice with one key. |
| `AAD_REQ`, `AAD_RES`, `TAG`, `nonce(counter)`, `ctrBytes(counter)` | Record constants and encodings. |
| `sha256`, `hkdf`, `aesKey` | WebCrypto wrappers. |

Path patterns, used by the client's `only` and the server's `protectedPaths`:

| Export | |
|---|---|
| `glob(pattern)` | A `RegExp` for the pattern. `*` is one path segment, `**` any depth, and a trailing `/**` also matches the path itself: `'/auth/**'` matches `/auth` and `/auth/a/b`. |
| `pathMatcher(patterns)` | `(path) => boolean`; the query string is ignored. |

Byte helpers: `concat`, `toB64`, `fromB64`, `toB64url`, `utf8`, `fromUtf8`.

TypeScript typings are included.

## Error behaviour

- `openResponse` and `openRaw` reject (with the WebCrypto `OperationError`) when a record does not
  authenticate: wrong key, wrong counter, or altered bytes. Treat any rejection as an invalid
  record; do not use partial output.
- Every function that uses WebCrypto throws `WebCrypto unavailable` when `crypto.subtle` is
  missing, which in a browser means the page is not a secure context (HTTPS or localhost).
- `kem.encapsulate` and `kem.decapsulate` throw on input of the wrong length.

## Turning Veilgate off

This package has no switch of its own. `enabled: false` is an option of `@veilgate-io/client` and of
`@veilgate-io/server` / `@veilgate-io/nestjs`, for example
`enabled: import.meta.env.VITE_VEILGATE_ENABLED !== 'false'` in the browser and
`enabled: process.env.VEILGATE_ENABLED !== 'false'` on the server.

## Security notes

- The token is a shared secret that gates the tunnel: it salts the key derivation, so the two
  sides derive the same keys only when they hold the same token. It is never sent.
- HTTPS is still required. These functions add a layer under TLS; they do not replace it.
- The record keys are symmetric. A server that stores them (the session store of
  `@veilgate-io/server`) must protect that storage; the default store keeps them in the memory of a
  single process.
- Counters are the only nonce input. A sender must never reuse a counter within a session, and a
  receiver must reject counters it has already seen.

## Browser support and Node version

- Browsers: current versions of Chrome, Edge, Firefox and Safari, in a secure context.
- Node 20.19 or later.
- ES modules only. One dependency:
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).

## License

[Apache License 2.0](./LICENSE)
