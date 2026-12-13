// Veilgate for Fastify. The tunnel endpoints are ordinary routes; a tunnelled call is replayed
// through fastify.inject(), so it runs the full request lifecycle (hooks, validation, handlers).
//
//   import { veilgateFastify } from '@veilgate-io/server';
//   await app.register(veilgateFastify, { token: process.env.VEILGATE_TOKEN });
import crypto from 'node:crypto';
import { VeilgateEngine } from './engine.js';

const INTERNAL = 'x-veilgate-internal';

/** Attach the routes and the protected-path hook to a Fastify instance right now (no plugin boundary). */
export function attachFastify(fastify, options) {
  const engine = options instanceof VeilgateEngine ? options : new VeilgateEngine(options);
  if (!engine.enabled) return engine;
  const marker = crypto.randomBytes(24).toString('base64url');   // proves a request came from our own inject()

  if (!fastify.hasContentTypeParser('application/octet-stream')) {
    fastify.addContentTypeParser('application/octet-stream', { parseAs: 'buffer' }, (req, body, done) => done(null, body));
  }
  fastify.addHook('onRequest', async (request, reply) => {
    const path = request.url.split('?')[0];
    if (engine.isProtected(path) && request.headers[INTERNAL] !== marker) {
      return reply.code(403).header('Cache-Control', 'no-store').send();   // no body: nothing says why
    }
  });

  const client = (request) => engine.clientKey?.(request.raw) ?? request.ip ?? 'unknown';
  const preflight = async (request, reply) => reply.code(204).headers({ ...engine.corsHeaders(request.headers.origin), ...engine.preflightHeaders }).send();
  fastify.options(engine.openPath, preflight);
  fastify.options(engine.callPath, preflight);

  fastify.post(engine.openPath, async (request, reply) => {
    const r = await engine.hello(Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0), client(request));
    reply.code(r.status).headers({ ...engine.corsHeaders(request.headers.origin), 'Cache-Control': 'no-store' });
    if (r.bytes) return reply.header('Content-Type', 'application/octet-stream').send(r.bytes);
    return r.json ? reply.send(r.json) : reply.send();
  });

  fastify.post(engine.callPath, { bodyLimit: engine.maxBodySize + 64 }, async (request, reply) => {
    const cors = engine.corsHeaders(request.headers.origin);
    const record = Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0);
    const opened = await engine.open(request.headers[engine.sessionHeader], record, client(request));
    if (opened.error) {
      reply.code(opened.error.status).headers({ ...cors, 'Cache-Control': 'no-store' });
      return opened.error.json ? reply.send(opened.error.json) : reply.send();
    }
    let status = 400;
    let body = { error: 'bad_request' };
    let split = { inner: undefined, outer: {} };
    if (!opened.invalid) {
      const outer = engine.inheritHeaders ? request.headers : (request.headers.host ? { host: request.headers.host } : {});
      const headers = { ...outer, ...opened.headers, [INTERNAL]: marker };
      for (const h of [engine.sessionHeader, 'content-length', 'content-type', 'transfer-encoding', 'accept-encoding']) if (!(h in opened.headers)) delete headers[h];
      const inject = { method: opened.method, url: opened.path, headers, remoteAddress: request.ip };
      if (opened.raw) {
        inject.payload = opened.raw;
        headers['content-type'] ??= 'application/octet-stream';
      } else if (opened.body !== undefined) {
        inject.payload = JSON.stringify(opened.body);
        headers['content-type'] ??= 'application/json';
      }
      const inner = await fastify.inject(inject);
      status = inner.statusCode;
      body = VeilgateEngine.bodyValue(inner.rawPayload, inner.headers['content-type']);
      split = engine.splitHeaders(inner.headers);
    }
    const sealed = await engine.seal(opened.ctx, status, body, split.inner);
    return reply.code(200).headers({ ...split.outer, ...cors, 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' }).send(sealed);
  });
  return engine;
}

/** Fastify plugin form. Its hook and routes apply to the instance it is registered on. */
export function veilgateFastify(fastify, options, done) {
  try { attachFastify(fastify, options); done(); } catch (e) { done(e); }
}
veilgateFastify[Symbol.for('skip-override')] = true;
veilgateFastify[Symbol.for('fastify.display-name')] = 'veilgate';
