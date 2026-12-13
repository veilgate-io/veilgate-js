// The Node server adapters against the real client, over real HTTP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import express from 'express';
import Fastify from 'fastify';
import { VeilgateError } from '@veilgate-io/client';
import { veilgate, withVeilgate, veilgateFastify } from '../src/index.js';
import { TOKEN, client, conformance, lockout, listen } from './helpers.js';

const options = (extra = {}) => ({ token: TOKEN, protectedPaths: ['/api/secret'], ...extra });

// A plain Node handler that reads the request stream itself.
async function nodeHandler(req, res) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks).toString();
  const url = new URL(req.url, 'http://x');
  const send = (status, obj, type = 'application/json') => { res.writeHead(status, { 'Content-Type': type }); res.end(typeof obj === 'string' ? obj : JSON.stringify(obj)); };
  if (url.pathname === '/api/echo') return send(200, { method: req.method, query: url.search, auth: req.headers.authorization || null, contentType: req.headers['content-type'] || null, body: body ? JSON.parse(body) : null });
  if (url.pathname === '/api/text') return send(200, 'plain 텍스트', 'text/plain; charset=utf-8');
  if (url.pathname === '/api/empty') { res.writeHead(204); return res.end(); }
  if (url.pathname === '/api/secret') return send(200, { secret: 'pineapple' });
  if (url.pathname === '/api/teapot') return send(418, { error: 'teapot' });
  send(404, { error: 'not_found' });
}

function expressApp(opts, parserFirst) {
  const app = express();
  if (parserFirst) app.use(express.json());
  app.use(veilgate(opts));
  if (!parserFirst) app.use(express.json());
  app.all('/api/echo', (req, res) => {
    const search = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
    res.json({ method: req.method, query: search, auth: req.get('authorization') || null, contentType: req.get('content-type') || null, body: req.body ?? null });
  });
  app.get('/api/text', (req, res) => res.type('text/plain').send('plain 텍스트'));
  app.get('/api/empty', (req, res) => res.status(204).end());
  app.get('/api/secret', (req, res) => res.json({ secret: 'pineapple' }));
  app.get('/api/teapot', (req, res) => res.status(418).json({ error: 'teapot' }));
  return app;
}

async function fastifyApp(opts) {
  const app = Fastify();
  await app.register(veilgateFastify, opts);
  app.all('/api/echo', async (req) => {
    const search = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
    return { method: req.method, query: search, auth: req.headers.authorization || null, contentType: req.headers['content-type'] || null, body: req.body ?? null };
  });
  app.get('/api/text', async (req, reply) => reply.type('text/plain; charset=utf-8').send('plain 텍스트'));
  app.get('/api/empty', async (req, reply) => reply.code(204).send());
  app.get('/api/secret', async () => ({ secret: 'pineapple' }));
  app.get('/api/teapot', async (req, reply) => reply.code(418).send({ error: 'teapot' }));
  await app.listen({ port: 0, host: '127.0.0.1' });
  return app;
}

test('node http', async (t) => {
  const server = createServer(withVeilgate(options(), nodeHandler));
  const base = await listen(server);
  t.after(() => server.close());
  await conformance(t, base);
  await lockout(t, base);
});

test('express, veilgate before the body parser', async (t) => {
  const server = createServer(expressApp(options(), false));
  const base = await listen(server);
  t.after(() => server.close());
  await conformance(t, base);
  await lockout(t, base);
});

test('express, body parser before veilgate', async (t) => {
  const server = createServer(expressApp(options(), true));
  const base = await listen(server);
  t.after(() => server.close());
  await conformance(t, base);
});

test('fastify', async (t) => {
  const app = await fastifyApp(options());
  const base = `http://127.0.0.1:${app.server.address().port}`;
  t.after(() => app.close());
  await conformance(t, base);
  await lockout(t, base);
});

test('minLevel 5: a 768-first client renegotiates, a 768-only client is refused', async (t) => {
  const server = createServer(withVeilgate(options({ minLevel: 5 }), nodeHandler));
  const base = await listen(server);
  t.after(() => server.close());
  const { tunnel, wire } = client(base, { suites: ['hybrid-768', 'hybrid-1024'] });
  assert.equal(await tunnel.get('/api/text'), 'plain 텍스트');
  assert.equal(tunnel.status.suite, 'hybrid-1024');
  assert.ok(wire.filter((w) => w.url.endsWith('/pq/open')).length >= 2);
  const only768 = client(base, { suites: ['hybrid-768'] }).tunnel;
  await assert.rejects(only768.get('/api/text'), (e) => e instanceof VeilgateError && e.code === 'suite_required');
});

test('enabled: false on both sides is a plain application', async (t) => {
  const server = createServer(withVeilgate(options({ enabled: false, token: undefined }), nodeHandler));
  const base = await listen(server);
  t.after(() => server.close());
  assert.equal((await fetch(`${base}/pq/open`, { method: 'POST', body: '{}' })).status, 404, 'no tunnel endpoints');
  assert.equal((await fetch(`${base}/api/secret`)).status, 200, 'protected paths are not enforced');
  const { tunnel, wire } = client(base, { enabled: false, getToken: undefined });
  assert.equal(tunnel.tunnels('/api/secret'), false);
  const r = await tunnel.post('/api/echo?x=1', { a: 1 }, { headers: { Authorization: 'Bearer t' } });
  assert.deepEqual(r, { method: 'POST', query: '?x=1', auth: 'Bearer t', contentType: 'application/json', body: { a: 1 } });
  const teapot = await tunnel.call('GET', '/api/teapot');
  assert.deepEqual([teapot.status, teapot.body], [418, { error: 'teapot' }]);
  assert.ok(wire.every((w) => !w.url.includes('/pq/')), 'no handshake');
  assert.equal(tunnel.status, null);
});

test('CORS: preflight and allowed origin', async (t) => {
  const server = createServer(withVeilgate(options({ cors: { allowedOrigins: ['https://app.example.com'] } }), nodeHandler));
  const base = await listen(server);
  t.after(() => server.close());
  const pre = await fetch(`${base}/pq/call`, { method: 'OPTIONS', headers: { Origin: 'https://app.example.com' } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), 'https://app.example.com');
  assert.equal(pre.headers.get('access-control-allow-headers'), 'Content-Type', 'no session header to allow');
  const other = await fetch(`${base}/pq/call`, { method: 'OPTIONS', headers: { Origin: 'https://evil.example.com' } });
  assert.equal(other.headers.get('access-control-allow-origin'), null);
});
