// Response headers inside the record, padding, the handshake rate limit, token rotation, warm-up
// and WebSockets through the tunnel: the real client against real servers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import express from 'express';
import Fastify from 'fastify';
import { WebSocketServer, WebSocket as NodeWebSocket } from 'ws';
import { VeilgateError } from '@veilgate-io/client';
import { veilgate, withVeilgate, veilgateFastify, attachWebSocket } from '../src/index.js';
import { TOKEN, client, listen } from './helpers.js';

// Node 20 has no global WebSocket; the `ws` client stands in for it there.
globalThis.WebSocket ??= NodeWebSocket;
const WebSocket = globalThis.WebSocket;

const call = (wire) => wire.filter((w) => w.url.endsWith('/pq/call'));

function headerApp(opts) {
  const app = express();
  app.use(veilgate({ token: TOKEN, ...opts }));
  app.get('/api/login', (req, res) => {
    res.cookie('sid', 'cookie-secret-123', { httpOnly: true });
    res.set('X-Request-Id', 'req-7f3a').set('Location', '/account/42');
    res.status(201).json({ ok: true });
  });
  app.get('/api/size/:n', (req, res) => res.json({ data: 'x'.repeat(Number(req.params.n)) }));
  return app;
}

test('response headers travel inside the record; only Set-Cookie stays outside by default', async () => {
  const server = createServer(headerApp());
  const base = await listen(server);
  try {
    const { tunnel, wire } = client(base);
    const r = await tunnel.call('GET', '/api/login');
    assert.equal(r.status, 201);
    assert.equal(r.headers['x-request-id'], 'req-7f3a');
    assert.equal(r.headers.location, '/account/42');
    assert.match(r.headers['content-type'], /^application\/json/);
    assert.equal(r.headers['set-cookie'], undefined, 'the cookie is not exposed to script');
    const outer = await fetch(`${base}/pq/call`, { method: 'POST', headers: call(wire)[0].reqHeaders, body: call(wire)[0].reqBody });
    assert.equal(outer.status, 409);                         // (a replay; we only wanted the wire copy below)
    const text = wire.map((w) => w.res.toString('latin1')).join('');
    assert.ok(!text.includes('req-7f3a') && !text.includes('/account/42'), 'no application header value on the wire');
  } finally { server.close(); }
});

test('outer response: exactly the cookie and the tunnel\'s own headers', async () => {
  const server = createServer(headerApp());
  const base = await listen(server);
  try {
    const seen = [];
    const transport = async (url, init) => { const res = await fetch(url, init); seen.push({ url: String(url), headers: Object.fromEntries(res.headers) }); return res; };
    const { tunnel } = client(base, { transport });
    await tunnel.call('GET', '/api/login');
    const h = seen.find((s) => s.url.endsWith('/pq/call')).headers;
    assert.match(h['set-cookie'], /^sid=cookie-secret-123/);
    for (const name of ['x-request-id', 'location', 'etag', 'x-powered-by']) assert.equal(h[name], undefined, name);
    assert.equal(h['content-type'], 'application/octet-stream');
    assert.equal(h['cache-control'], 'no-store');
  } finally { server.close(); }
});

test('outerHeaders: [] keeps the cookie inside too', async () => {
  const server = createServer(headerApp({ outerHeaders: [] }));
  const base = await listen(server);
  try {
    const seen = [];
    const transport = async (url, init) => { const res = await fetch(url, init); seen.push(Object.fromEntries(res.headers)); return res; };
    const { tunnel } = client(base, { transport });
    const r = await tunnel.call('GET', '/api/login');
    assert.match([].concat(r.headers['set-cookie'])[0], /^sid=cookie-secret-123/);
    assert.ok(seen.every((h) => h['set-cookie'] === undefined));
  } finally { server.close(); }
});

test('fastify: headers inside the record', async () => {
  const app = Fastify();
  await app.register(veilgateFastify, { token: TOKEN });
  app.get('/api/h', async (req, reply) => reply.header('X-Request-Id', 'req-9').header('Set-Cookie', 'a=1').send({ ok: true }));
  await app.listen({ port: 0, host: '127.0.0.1' });
  try {
    const seen = [];
    const transport = async (url, init) => { const res = await fetch(url, init); seen.push({ url: String(url), headers: Object.fromEntries(res.headers) }); return res; };
    const { tunnel } = client(`http://127.0.0.1:${app.server.address().port}`, { transport });
    const r = await tunnel.call('GET', '/api/h');
    assert.equal(r.headers['x-request-id'], 'req-9');
    const outer = seen.find((s) => s.url.endsWith('/pq/call')).headers;
    assert.equal(outer['x-request-id'], undefined);
    assert.equal(outer['set-cookie'], 'a=1');
  } finally { await app.close(); }
});

test('padding: requests and responses of different sizes have the same length on the wire', async () => {
  const server = createServer(headerApp());
  const base = await listen(server);
  try {
    const { tunnel, wire } = client(base);
    for (const n of [1, 20, 60]) await tunnel.get(`/api/size/${n}`);
    const calls = call(wire);
    assert.deepEqual([...new Set(calls.map((w) => w.reqBody.length))], [8 + 256 + 16]);
    assert.deepEqual([...new Set(calls.map((w) => w.res.length))], [8 + 256 + 16]);
    assert.equal((await tunnel.get('/api/size/400')).data.length, 400);
    assert.equal(call(wire).at(-1).res.length, 8 + 768 + 16);

    // Padding is each sender's own choice: an unpadded client talks to a padding server and back.
    const bare = client(base, { pad: 0 });
    assert.equal((await bare.tunnel.get('/api/size/3')).data, 'xxx');
    assert.ok(call(bare.wire)[0].reqBody.length < 100);
  } finally { server.close(); }
});

test('pad: 0 on the server leaves response records at their natural length', async () => {
  const server = createServer(headerApp({ pad: 0 }));
  const base = await listen(server);
  try {
    const { tunnel, wire } = client(base);
    await tunnel.get('/api/size/1');
    await tunnel.get('/api/size/9');
    const [a, b] = call(wire).map((w) => w.res.length);
    assert.ok(b > a && b < 8 + 256 + 16, `unpadded lengths differ and stay below one block: ${a}, ${b}`);
  } finally { server.close(); }
});

test('handshake rate limit: 429 rate_limited, and it does not touch other clients', async () => {
  const key = { current: 'a' };
  const server = createServer(withVeilgate({ token: TOKEN, handshakeLimit: { max: 3, windowMs: 60_000 }, clientKey: () => key.current },
    (req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}'); }));
  const base = await listen(server);
  try {
    for (let i = 0; i < 3; i++) assert.deepEqual(await client(base).tunnel.get('/x'), { ok: true });
    await assert.rejects(client(base).tunnel.get('/x'), (e) => e instanceof VeilgateError && e.status === 429 && e.code === 'rate_limited');
    key.current = 'b';
    assert.deepEqual(await client(base).tunnel.get('/x'), { ok: true });
  } finally { server.close(); }
});

test('token rotation: the previous token keeps working, an older one does not', async () => {
  const mw = veilgate({ token: 'new-token-0123456789abcdef0123456789', previousTokens: ['old-token-0123456789abcdef0123456789'] });
  const server = createServer((req, res) => mw(req, res, () => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}'); }));
  const base = await listen(server);
  try {
    for (const token of ['new-token-0123456789abcdef0123456789', 'old-token-0123456789abcdef0123456789']) {
      const { tunnel, wire } = client(base, { getToken: () => token });
      for (let i = 0; i < 3; i++) assert.deepEqual(await tunnel.get('/x'), { ok: true });
      assert.equal(wire.filter((w) => w.url.endsWith('/pq/open')).length, 1, 'one handshake, whichever token');
    }
    assert.equal(mw.engine.store.size, 2, 'the key sets of the tokens not used are dropped');
    await assert.rejects(client(base, { getToken: () => 'older-token-0123456789abcdef012345678' }).tunnel.get('/x'),
      (e) => e instanceof VeilgateError && e.status === 401);
    assert.equal(mw.engine.store.size, 2, 'a failed first record burns every pending key set');
  } finally { server.close(); }
});

test('connect() performs the handshake ahead of the first call', async () => {
  const server = createServer(headerApp());
  const base = await listen(server);
  try {
    const { tunnel, wire } = client(base);
    assert.equal(tunnel.status, null);
    await Promise.all([tunnel.connect(), tunnel.connect()]);
    assert.equal(tunnel.status.suite, 'hybrid-768');
    assert.equal(wire.length, 1);
    await tunnel.get('/api/size/1');
    assert.equal(wire.filter((w) => w.url.endsWith('/pq/open')).length, 1);
  } finally { server.close(); }
});

// ------------------------------------------------------------------------------------------ WebSocket

/** An application with its own WebSocket server at /chat, and the tunnel in front of it. */
async function chatServer(opts = {}) {
  const mw = veilgate({ token: TOKEN, ...opts });
  const server = createServer((req, res) => mw(req, res, () => { res.writeHead(404); res.end(); }));
  const wss = new WebSocketServer({ server, path: '/chat', handleProtocols: (protocols) => (protocols.has('v2') ? 'v2' : false) });
  const seen = [];
  wss.on('connection', (ws, req) => {
    seen.push({ url: req.url, auth: req.headers.authorization, session: req.headers['x-pq-session'] });
    ws.send(`welcome ${new URL(req.url, 'http://x').searchParams.get('room')}`);
    ws.on('message', (data, isBinary) => {
      if (!isBinary && data.toString() === 'bye') return ws.close(4001, 'see you');
      ws.send(isBinary ? Buffer.from(data).reverse() : `echo:${data}`, { binary: isBinary });
    });
  });
  const base = await listen(server);
  const tunnelWs = await attachWebSocket(server, mw);
  const close = () => { tunnelWs.close(); wss.close(); server.closeAllConnections?.(); server.close(); };
  return { base, seen, wss, mw, close };
}

/** A WebSocket constructor that records every outer frame. */
function recordingWebSocket(frames) {
  return class extends WebSocket {
    constructor(url) {
      super(url);
      this.addEventListener('message', (ev) => frames.push({ dir: 'in', bytes: Buffer.from(ev.data) }));
    }
    send(data) { frames.push({ dir: 'out', bytes: Buffer.from(data) }); super.send(data); }
  };
}

const once = (target, type) => new Promise((resolve) => target.addEventListener(type, resolve, { once: true }));
const nextMessage = (ws) => once(ws, 'message').then((ev) => ev.data);

test('websocket: text and binary both ways, headers and subprotocol restored, nothing readable outside', async () => {
  const { base, seen, close } = await chatServer();
  try {
    const frames = [];
    const { tunnel } = client(base, { WebSocket: recordingWebSocket(frames) });
    const ws = tunnel.webSocket('/chat?room=blue', { protocols: ['v1', 'v2'], headers: { Authorization: 'Bearer ws-jwt' } });
    assert.equal(ws.readyState, 0);
    const first = nextMessage(ws);
    await once(ws, 'open');
    assert.equal(ws.readyState, 1);
    assert.equal(ws.protocol, 'v2');
    assert.equal(await first, 'welcome blue');
    ws.send('hello 세계');
    assert.equal(await nextMessage(ws), 'echo:hello 세계');
    ws.send(Uint8Array.of(1, 2, 3));
    assert.deepEqual(new Uint8Array(await nextMessage(ws)), Uint8Array.of(3, 2, 1));
    assert.deepEqual(seen, [{ url: '/chat?room=blue', auth: 'Bearer ws-jwt', session: undefined }]);

    const closed = once(ws, 'close');
    ws.close(4002, 'done');
    const ev = await closed;
    assert.deepEqual([ev.code, ev.reason, ev.wasClean], [4002, 'done', true]);
    assert.equal(ws.readyState, 3);

    const outer = Buffer.concat(frames.map((f) => f.bytes)).toString('latin1');
    for (const secret of ['/chat', 'room=blue', 'ws-jwt', 'hello', 'welcome', 'echo:', TOKEN]) assert.ok(!outer.includes(secret), `"${secret}" is readable on the wire`);
    // Messages are padded to the block: short messages are indistinguishable by length.
    const sizes = frames.slice(3).map((f) => f.bytes.length);
    assert.deepEqual([...new Set(sizes)], [8 + 256 + 16]);
  } finally { close(); }
});

test('websocket: the application closes with a code and a reason', async () => {
  const { base, close } = await chatServer();
  try {
    const { tunnel } = client(base);
    const ws = tunnel.webSocket('/chat?room=x');
    await once(ws, 'open');
    await nextMessage(ws);
    const closed = once(ws, 'close');
    ws.send('bye');
    const ev = await closed;
    assert.deepEqual([ev.code, ev.reason, ev.wasClean], [4001, 'see you', true]);
  } finally { close(); }
});

test('websocket: a path the application does not serve fails with an error and a close', async () => {
  const { base, close } = await chatServer();
  try {
    const { tunnel } = client(base);
    const ws = tunnel.webSocket('/nowhere');
    let failed = false;
    ws.onerror = () => { failed = true; };
    const ev = await once(ws, 'close');
    assert.equal(failed, true);
    assert.equal(ev.wasClean, false);
    assert.match(ev.reason, /^HTTP 4\d\d$/);
  } finally { close(); }
});

test('websocket: a wrong token is refused and counted; a forgotten session is renewed once', async () => {
  const { base, mw, close } = await chatServer();
  try {
    const bad = client(base, { getToken: () => 'wrong-token-0123456789abcdef0123456789' });
    const ev = await once(bad.tunnel.webSocket('/chat?room=x'), 'close');
    assert.equal(ev.code, 4403);
    assert.equal(bad.tunnel.status, null, 'the client drops keys the server refused');
    assert.equal(await mw.engine.store.failures('127.0.0.1') + await mw.engine.store.failures('::ffff:127.0.0.1'), 1);

    const { tunnel, wire } = client(base);
    await tunnel.connect();
    const sid = wire[0].res.toString().match(/"sid":"([^"]+)"/)[1];
    await mw.engine.store.delete(sid);                       // the server restarts, or the session expires
    const ws = tunnel.webSocket('/chat?room=again');
    assert.equal(await nextMessage(ws), 'welcome again');
    assert.equal(wire.filter((w) => w.url.endsWith('/pq/open')).length, 2);
    ws.close();
    await once(ws, 'close');
  } finally { close(); }
});

test('websocket: a replayed or altered record ends the connection', async () => {
  const { base, close } = await chatServer();
  try {
    const frames = [];
    let raw;
    const Recording = recordingWebSocket(frames);
    const { tunnel } = client(base, { WebSocket: class extends Recording { constructor(url) { super(url); raw = this; } } });
    const ws = tunnel.webSocket('/chat?room=x');
    await once(ws, 'open');
    await nextMessage(ws);
    ws.send('one');
    await nextMessage(ws);
    const sent = frames.filter((f) => f.dir === 'out').at(-1).bytes;
    const closed = once(ws, 'close');
    WebSocket.prototype.send.call(raw, sent);                // the same record again
    const ev = await closed;
    assert.deepEqual([ev.code, ev.wasClean], [4400, false]);
  } finally { close(); }
});

test('websocket: other upgrade paths still reach the application directly', async () => {
  const { base, close } = await chatServer();
  try {
    const plain = new WebSocket(`${base.replace('http', 'ws')}/chat?room=plain`);
    assert.equal(await nextMessage(plain), 'welcome plain');
    plain.close();
  } finally { close(); }
});
