# @veilgate-io/nestjs

The Veilgate server side as a NestJS module, for both the Express and the Fastify platform. The
module answers the Veilgate handshake, decrypts each request that arrives through the tunnel
before Nest routes it, and encrypts the response. Controllers, guards, pipes and interceptors see
an ordinary request.

It is a thin wrapper around
[`@veilgate-io/server`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server). The
client is [`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js/tree/main/packages/client).

## Install

```sh
npm install @veilgate-io/nestjs
```

`@nestjs/common` and `@nestjs/core` (10 or later) are peer dependencies.

## Minimal example

```ts
import { Module } from '@nestjs/common';
import { VeilgateModule } from '@veilgate-io/nestjs';

@Module({
  imports: [
    VeilgateModule.forRoot({ token: process.env.VEILGATE_TOKEN }),
  ],
  controllers: [UsersController],
})
export class AppModule {}
```

Nothing else changes: `NestFactory.create(AppModule)` or
`NestFactory.create(AppModule, new FastifyAdapter())` as before. The client is configured with
`baseUrl: '/pq'`.

Options from a factory, for example with `@nestjs/config`:

```ts
import { ConfigModule, ConfigService } from '@nestjs/config';

VeilgateModule.forRootAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    token: config.getOrThrow<string>('VEILGATE_TOKEN'),
    protectedPaths: ['/auth/**'],
  }),
});
```

`useFactory` may return a promise.

## Options

`VeilgateModule.forRoot(options)` and the object returned by `useFactory` take the options of
`@veilgate-io/server`:

| Option | Type | Default | |
|---|---|---|---|
| `token` | `string` | required (or `getToken`) unless `enabled: false` | The shared access token. Never sent over the wire; it salts the key derivation. |
| `getToken` | `() => string \| Promise<string>` | | Instead of `token`, for example to read it from a secret manager. Called at each handshake. |
| `enabled` | `boolean` | `true` | `false` makes the module do nothing: no tunnel endpoints, `protectedPaths` not enforced. |
| `basePath` | `string` | `'/pq'` | Prefix of the tunnel endpoints: they are `{basePath}{openPath}` and `{basePath}{callPath}`. |
| `openPath` | `string` | `'/open'` | Path segment of the plaintext handshake endpoint, appended to `basePath`. Must match the client's `openPath`. |
| `callPath` | `string` | `'/call'` | Path segment of the encrypted-record endpoint, appended to `basePath`. Must match the client's `callPath`. |
| `sessionHeader` | `string` | none | By default the session id is the first 16 bytes of each call body and there is no header. Set a name to read it from that request header instead; the client must be given the same name. |
| `errorCodes` | `boolean` | `true` | `false` answers the tunnel's own errors with the status and an empty body. |
| `inheritHeaders` | `boolean` | `true` | `false` gives your application only `Host` and the headers the client sent inside the tunnel; cookies of the outer request are dropped. |
| `compress` | `string[]` | none | Path patterns whose responses are compressed before they are encrypted. Never paths that mix a secret with caller-chosen input. |
| `fields` | object | field names unchanged | Renames the handshake JSON fields (a partial map merged over the defaults): `v`, `suites`, `pk` in the request, `suite`, `sid`, `ct` in the response (and `suite` in the 426 body). Must match the client's `fields`. |
| `minLevel` | `3 \| 5` | `3` | Minimum NIST level a client must negotiate. `3` accepts `hybrid-768` and `hybrid-1024`; `5` accepts only `hybrid-1024`. |
| `protectedPaths` | `string[]` | none | Path patterns answered only through the tunnel; a direct request gets `403`. `*` is one path segment, `**` any depth; `'/auth/**'` also matches `/auth`. |
| `store` | object | in memory | Where sessions and failure counters live. For more than one instance see the [server README](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server#running-more-than-one-instance). |
| `sessionTtlMs` | `number` | `86400000` (24 h) | Idle lifetime of a session. |
| `pendingTtlMs` | `number` | `60000` (60 s) | Lifetime of a session that has not yet sent a valid request. |
| `seenMax` | `number` | `1024` | Request counters remembered per session to detect replays. |
| `maxBodySize` | `number` | `1048576` (1 MiB) | Largest request accepted through the tunnel, in bytes. |
| `lockout` | `{ maxFailures?, durationMs? }` | `{ maxFailures: 10, durationMs: 900000 }` | Requests that fail to decrypt, per client, before that client gets `429`. `maxFailures: 0` turns it off. |
| `cors` | `{ allowedOrigins?, allowCredentials? }` | no CORS headers | CORS for the two tunnel endpoints only. |
| `clientKey` | `(req) => string` | socket address (`request.ip` on Fastify) | Identifies a client for the lockout. `req` is the Node `IncomingMessage`. |

`forRootAsync` takes `{ imports?, inject?, useFactory }`.

Paths are matched against the URL as the client sends it. If the application uses
`app.setGlobalPrefix('api')`, write `protectedPaths: ['/api/auth/**']`, and the client calls
`/api/auth/login`. `basePath` is not affected by the global prefix.

The module also exports the injection token `VEILGATE_OPTIONS` and the `VeilgateOptions` type.

`openPath`, `callPath`, `sessionHeader` and `fields` change names on the wire; configure the
client and the module alike. Since 0.3 the handshake is sealed with a key derived from the token and
the session id travels in the call body, so an observer sees two paths and binary bodies of padded
length: no field name, no suite id, no Veilgate header. Renaming the paths removes the last fixed
string. None of this replaces the token or TLS.

## Error behaviour

The same as `@veilgate-io/server`; the full table is in the
[server README](https://github.com/veilgate-io/veilgate-js/tree/main/packages/server#error-behaviour). In short:

- Errors of the tunnel itself are plain JSON `{ "error": "<code>" }`: `401 pq_session` (unknown
  session; clients re-handshake on their own), `401 unauthorized` (the request did not decrypt:
  wrong token or altered), `409 pq_replay`, `426 suite_required`, `429 locked`, `413 too_large`,
  `400 bad_request`.
- A path in `protectedPaths` requested outside the tunnel gets `403` with an empty body.
  This answer is produced before Nest's routing, so exception filters do not see it.
- Whatever the application answers, including exceptions mapped by Nest (`NotFoundException`,
  validation errors), travels inside the tunnel and reaches the client with that status.
- The application fails to start when neither `token` nor `getToken` is set and `enabled` is not
  `false`.

## Turning it off per environment

```ts
VeilgateModule.forRoot({
  enabled: process.env.VEILGATE_ENABLED !== 'false',
  token: process.env.VEILGATE_TOKEN,
  protectedPaths: ['/auth/**'],
});
```

With `enabled: false` the module installs nothing: the tunnel endpoints answer 404, protected
paths are reachable directly, and `token` is not needed. Set `enabled: false` on the client in the
same environment so that it sends ordinary requests.

## Security notes

- The token is a shared secret that gates the tunnel. Whoever has it can open a tunnel. It is not
  user authentication: keep your guards and login as they are.
- HTTPS is still required. Veilgate is a second layer under TLS, not a replacement.
- Without `protectedPaths`, every route stays reachable by ordinary requests as well as through
  the tunnel.
- The default session store lives in the memory of one process. It is correct for a single
  instance, or for several instances behind a load balancer with sticky sessions. For a cluster
  without sticky sessions pass a custom `store` backed by shared storage; the interface is in the
  server README.
- Behind a reverse proxy, set `clientKey` (or `trustProxy` on the Fastify adapter). Otherwise the
  lockout counts every client under the proxy's address.

## Requirements

- Node 20.19 or later.
- NestJS 10 or later; tested with NestJS 11 on `@nestjs/platform-express` and
  `@nestjs/platform-fastify`.
- The package is an ES module. A NestJS project compiled to CommonJS can still import it, because
  Node 20.19 and later load ES modules through `require()`.
- TypeScript typings are included.

## License

[Apache License 2.0](./LICENSE)
