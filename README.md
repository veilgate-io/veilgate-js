# Veilgate for JavaScript

Veilgate adds a second layer of encryption between the browser and your server, inside the HTTPS
connection you already have: a hybrid post-quantum key exchange (ML-KEM combined with a classical
curve), then AES-256-GCM records that carry the method, path, headers and body of each request.
An attacker who records the traffic today and breaks the TLS key exchange later, or who can read
the traffic where TLS ends before your server, sees only those records.

This repository holds the JavaScript implementation: the client for browsers and Node, and the
server side for Node.

| Package | What it is |
|---|---|
| [`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/client) | `VeilgateTunnel`: the client, for browsers and Node. |
| [`@veilgate-io/server`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server) | Server side for `node:http`, Express / Connect and Fastify. |
| [`@veilgate-io/nestjs`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/nestjs) | `VeilgateModule` for NestJS, on the Express and Fastify platforms. |
| [`@veilgate-io/core`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/core) | Cipher suites, key schedule and record format shared by the packages above. You rarely install it yourself. |

## Quick start

Server (Express):

```js
import express from 'express';
import { veilgate } from '@veilgate-io/server';

const app = express();
app.use(veilgate({ token: process.env.VEILGATE_TOKEN }));   // before your routes
app.use(express.json());
app.post('/api/orders', (req, res) => res.status(201).json({ received: req.body }));
app.listen(3000);
```

Client (browser or Node):

```js
import { VeilgateTunnel } from '@veilgate-io/client';

const api = new VeilgateTunnel({
  baseUrl: '/pq',                    // the server answers on /pq/open and /pq/call
  getToken: () => VEILGATE_TOKEN,    // the same value the server was given
});

const order = await api.post('/api/orders', { item: 'book', qty: 1 });   // { received: { item: 'book', qty: 1 } }
```

The route handler receives an ordinary request and needs no changes. On the wire there is one
`POST /pq/open` for the handshake, then one `POST /pq/call` per request with a binary body.

Both sides take `enabled: false`, which turns Veilgate off without touching the calling code; see
the package READMEs.

The plaintext handshake naming is configurable: `openPath`, `callPath`, `sessionHeader` and the
handshake `fields` can be renamed (set the same values on the client and the server). This only
changes how the handshake looks on the wire, to hide it from path- and string-based fingerprinting;
it is not a substitute for the token or for TLS. See the package READMEs.

## Other servers

The client works with any server that implements the protocol:

- [veilgate-java](https://github.com/veilgate-io/veilgate-java): Spring WebFlux, Spring Cloud Gateway, Spring MVC and Servlet.
- [veilgate-go](https://github.com/veilgate-io/veilgate-go): a standalone proxy to put behind nginx, Apache, Caddy or HAProxy.

The protocol is specified at [veilgate-io/spec](https://github.com/veilgate-io/spec).

## What it does not do

- It does not replace TLS. HTTPS is still required: the browser needs a secure context for
  WebCrypto, and your JavaScript itself is delivered over TLS.
- The access token is a shared secret that decides who may open a tunnel. It is not user
  authentication; keep your login, sessions and authorization as they are.
- Requests and responses of any type (JSON, text, files, multipart forms) go through the tunnel,
  each buffered whole as one record; raise the server's `maxBodySize` for uploads. Responses that
  never end (server-sent events) do not fit: use a WebSocket, or keep that path outside `only`.
- Existing `fetch` and axios code needs no changes: `tunnel.install()` routes it through the tunnel.

## Development

Node 20.19 or later.

```sh
npm ci
npm test                # every package
npm run typecheck       # the TypeScript typings
node scripts/check-pack.mjs   # what each package would publish
```

Releasing: `node scripts/set-version.mjs 0.3.0` sets the version in all four packages and in the
dependency ranges between them. Commit, then push the tag `v0.3.0`; the release workflow tests,
publishes the packages to npm and creates the GitHub Release.

## License

[Apache License 2.0](./LICENSE)
