// Compile-only check of the hand-written typings (`npm run typecheck`). Never executed.
import { createServer } from 'node:http';
import Fastify from 'fastify';
import { Module } from '@nestjs/common';
import { SUITES, DEFAULT_SUITES, deriveKeys, sealRequest, openResponse, pathMatcher, glob, type SessionKeys } from '@veilgate-io/core';
import { VeilgateTunnel, VeilgateError, type CallResult } from '@veilgate-io/client';
import {
  veilgate, withVeilgate, veilgateFastify, attachFastify, VeilgateEngine, MemorySessionStore,
  type SessionStore, type VeilgateOptions,
} from '@veilgate-io/server';
import { VeilgateModule, VEILGATE_OPTIONS } from '@veilgate-io/nestjs';

// core
const level: 3 | 5 = SUITES['hybrid-768'].level;
const ids: string[] = DEFAULT_SUITES;
const matches: boolean = pathMatcher(['/auth/**'])('/auth/login');
const re: RegExp = glob('/users/*/card');
export async function coreRoundTrip(keys: SessionKeys) {
  const derived = await deriveKeys(SUITES['hybrid-1024'], new Uint8Array(32), 'token', new Uint8Array(1), new Uint8Array(1));
  const record: Uint8Array = await sealRequest(derived, 1, { m: 'GET', p: '/x', h: { authorization: 'Bearer t' } });
  const { s, b } = await openResponse(keys, 1, record);
  return [s, b];
}

// client
const tunnel = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => 'token', suites: ['hybrid-1024'], only: ['/auth/**'], plainBaseUrl: '/api' });
new VeilgateTunnel({ getToken: () => 't', openPath: '/api/v2/s', callPath: '/api/v2/c', sessionHeader: 'X-Ctx', fields: { v: 'proto', sid: 'ticket' } });
new VeilgateTunnel({ enabled: false });
new VeilgateTunnel({ getToken: () => 't', transport: fetch });
new VeilgateTunnel({ getToken: () => 't', transport: (url, init) => fetch(url, init) });
export async function clientCalls() {
  const me = await tunnel.get<{ id: number }>('/users/me');
  const id: number = me.id;
  const result: CallResult<{ ok: boolean }> = await tunnel.call('POST', '/orders', { n: 1 }, { headers: { Authorization: 'Bearer t' } });
  await tunnel.del('/orders/1');
  await tunnel.put('/orders/1', {});
  await tunnel.patch('/orders/1', {});
  await tunnel.json('GET', '/orders');
  try { await tunnel.post('/x', {}); } catch (e) {
    if (e instanceof VeilgateError && e.code === 'unauthorized') tunnel.reset();
  }
  const suite: string | undefined = tunnel.status?.suite;
  return [id, result.status, suite, tunnel.tunnels('/x'), tunnel.enabled];
}

// server
const options: VeilgateOptions = {
  token: 't', basePath: '/pq', minLevel: 5, protectedPaths: ['/auth/**'], sessionTtlMs: 1, pendingTtlMs: 1, seenMax: 8,
  maxBodySize: 1024, lockout: { maxFailures: 3, durationMs: 1000 }, cors: { allowedOrigins: ['https://app.example.com'], allowCredentials: true },
  clientKey: (req) => String(req.headers['x-forwarded-for'] ?? req.socket.remoteAddress),
  store: new MemorySessionStore(),
};
const mw = veilgate(options);
const engine: VeilgateEngine = mw.engine;
new VeilgateEngine({ token: 't', openPath: '/api/v2/s', callPath: '/api/v2/c', sessionHeader: 'X-Ctx', fields: { v: 'proto', sid: 'ticket' } });
const paths: string[] = [engine.openPath, engine.callPath, engine.sessionHeader, engine.fields.sid];
createServer(withVeilgate({ getToken: async () => 't' }, (req, res) => { res.end(req.url); }));
createServer((req, res) => { void mw(req, res, () => res.end()); });
veilgate(new VeilgateEngine({ enabled: false }));

const custom: SessionStore = {
  create() {}, find: () => null, acceptCounter: async () => true, nextOutCounter: () => 1, delete() {},
  recordFailure: () => 1, failures: () => 0,
};
new VeilgateEngine({ token: 't', store: custom });
export async function engineUse(record: Buffer) {
  const hello = await engine.hello(record, 'client');
  const opened = await engine.open('sid', record, 'client');
  if (opened.error) return opened.error.status;
  if (opened.invalid) return engine.seal(opened.ctx, 400, { error: 'bad_request' });
  const text: string = opened.method + opened.path + opened.headers['authorization'];
  return [hello.status, text, await engine.seal(opened.ctx, 200, VeilgateEngine.bodyValue(record))];
}

const app = Fastify();
void app.register(veilgateFastify, options);
const attached: VeilgateEngine = attachFastify(app, options);

// nestjs
@Module({
  imports: [
    VeilgateModule.forRoot({ token: 't', enabled: process.env.VEILGATE_ENABLED !== 'false' }),
    VeilgateModule.forRootAsync({ inject: ['CONFIG'], useFactory: async (config: { token: string }) => ({ token: config.token }) }),
  ],
})
export class AppModule {}

export const used = [level, ids, matches, re, attached, VEILGATE_OPTIONS];

// 0.2.0 additions: response headers, padding, warm-up, rotation, rate limit, WebSockets.
async function additions(tunnel: VeilgateTunnel) {
  await tunnel.connect();
  const r = await tunnel.call('GET', '/x');
  const type: string | string[] | undefined = r.headers['content-type'];
  const ws = tunnel.webSocket('/chat', { protocols: ['v1'], headers: { Authorization: 'Bearer t' } });
  ws.onmessage = (ev) => { const data: string | ArrayBuffer = ev.data; void data; };
  ws.onclose = (ev) => { const code: number = ev.code; void code; };
  ws.send('hi');
  ws.close(1000, 'bye');
  void type;
}
void additions;
