// End-to-end tests for the client tunnel against the Node server engine, both cipher suites,
// plus the attacker's view (nothing readable on the wire) and negotiation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { VeilgateTunnel, VeilgateError } from '../src/tunnel.js';
import { VeilgateEngine } from '@veilgate-io/server';

const TOKEN = 'interop-token-0123456789abcdef0123456789';

// A dispatch standing in for the downstream API.
const dispatch = (m, p, b, h) => {
  if (m === 'GET' && p === '/time') return { status: 200, body: { now: 123 } };
  if (m === 'GET' && p === '/secret') return { status: 200, body: { secret: 'pineapple' } };
  if (m === 'POST' && p === '/echo') return { status: 200, body: { echo: b } };
  if (m === 'GET' && p === '/whoami') return { status: 200, body: { auth: h.authorization || null } };
  return { status: 404, body: { error: 'not_found' } };
};

/** Wire the server engine to a VeilgateTunnel through an in-memory fetch, recording every byte. */
function connect(serverOpts = {}, tunnelOpts = {}) {
  const engine = new VeilgateEngine({ token: TOKEN, minLevel: 3, ...serverOpts });
  const json = (status, body, entry) => mkRes(status, Buffer.from(JSON.stringify(body)), 'application/json', entry);
  const callRaw = async (sid, buf, entry) => {
    const opened = await engine.open(sid, Buffer.from(buf), 'test-client');
    if (opened.error) return json(opened.error.status, opened.error.json, entry);
    const inner = await dispatch(opened.method, opened.path, opened.body, opened.headers);
    return mkRes(200, await engine.seal(opened.ctx, inner.status, inner.body), 'application/octet-stream', entry);
  };
  const wire = [];
  const transport = async (url, init) => {
    const path = new URL(url, 'http://x').pathname;
    const entry = { path, reqBody: Buffer.from(init.body) };
    wire.push(entry);
    if (path === '/pq/open') {
      const r = await engine.hello(JSON.parse(init.body), 'test-client');
      return json(r.status, r.json, entry);
    }
    return callRaw(init.headers['X-PQ-Session'], init.body, entry);
  };
  const tunnel = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => TOKEN, transport, ...tunnelOpts });
  return { vg: { callRaw }, tunnel, wire };
}
function mkRes(status, buf, type, entry) {
  if (entry) entry.res = buf;
  return { status, ok: status >= 200 && status < 300, headers: { get: () => type }, json: async () => JSON.parse(buf.toString()), arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length) };
}

test('hybrid-768: handshake + calls carry no token, path or body on the wire', async () => {
  const { tunnel, wire } = connect();
  assert.deepEqual((await tunnel.call('GET', '/time')).body, { now: 123 });
  assert.equal(await tunnel.get('/secret').then((b) => b.secret), 'pineapple');
  assert.deepEqual(await tunnel.post('/echo', { a: 1 }), { echo: { a: 1 } });
  assert.deepEqual(await tunnel.get('/whoami', { headers: { Authorization: 'Bearer jwt-abc' } }), { auth: 'Bearer jwt-abc' });
  assert.equal(tunnel.status.suite, 'hybrid-768');
  assert.equal(tunnel.status.level, 3);

  const all = wire.map((w) => w.reqBody.toString('latin1') + (w.res ? w.res.toString('latin1') : '')).join('');
  assert.ok(!all.includes(TOKEN), 'token never on the wire');
  assert.ok(!all.includes('/secret') && !all.includes('pineapple') && !all.includes('jwt-abc'), 'path, body and headers encrypted');
  assert.equal(wire.filter((w) => w.path === '/pq/open').length, 1, 'one handshake, reused');
});

test('hybrid-1024 when the client prefers it', async () => {
  const { tunnel } = connect({}, { suites: ['hybrid-1024', 'hybrid-768'] });
  assert.deepEqual((await tunnel.call('GET', '/time')).body, { now: 123 });
  assert.equal(tunnel.status.suite, 'hybrid-1024');
  assert.equal(tunnel.status.level, 5);
});

test('server minLevel 5 forces a client that prefers hybrid-768 to re-negotiate', async () => {
  const { tunnel, wire } = connect({ minLevel: 5 }, { suites: ['hybrid-768', 'hybrid-1024'] });
  assert.deepEqual((await tunnel.call('GET', '/time')).body, { now: 123 });
  assert.equal(tunnel.status.suite, 'hybrid-1024');
  assert.ok(wire.filter((w) => w.path === '/pq/open').length >= 2, 'renegotiated after 426');
});

test('a client that only allows hybrid-768 refuses a server that demands hybrid-1024', async () => {
  const { tunnel } = connect({ minLevel: 5 }, { suites: ['hybrid-768'] });
  await assert.rejects(tunnel.get('/time'), (e) => e instanceof VeilgateError && e.status === 426 && e.code === 'suite_required');
  assert.equal(tunnel.status, null);
});

test('a wrong token cannot open the tunnel', async () => {
  const { tunnel } = connect({}, { getToken: () => 'wrong-token' });
  await assert.rejects(tunnel.get('/secret'), (e) => e instanceof VeilgateError && e.status === 401);
});

test('replay of a captured request record is rejected', async () => {
  const { vg, tunnel, wire } = connect();
  await tunnel.call('GET', '/time');
  const sent = wire.find((w) => w.path === '/pq/call');
  const sid = JSON.parse(wire.find((w) => w.path === '/pq/open').res.toString()).sid;
  assert.equal((await vg.callRaw(sid, sent.reqBody)).status, 409); // same record again
});

test('tampering one byte of a request is rejected', async () => {
  const { vg, tunnel, wire } = connect();
  await tunnel.call('GET', '/time');
  const sent = wire.find((w) => w.path === '/pq/call');
  const sid = JSON.parse(wire.find((w) => w.path === '/pq/open').res.toString()).sid;
  const bent = Buffer.from(sent.reqBody); bent[12] ^= 1;
  assert.equal((await vg.callRaw(sid, bent)).status, 401);
});

test('only: sensitive paths go through the tunnel, the rest as ordinary requests', async () => {
  const plain = [];
  const { tunnel, wire } = connect();
  const inner = tunnel.transport;
  tunnel.transport = async (url, init) => {
    if (String(url).startsWith('/pq/')) return inner(url, init);
    plain.push({ url, init });
    return { status: 200, text: async () => JSON.stringify({ plain: url }) };
  };
  tunnel.only = null;
  const selective = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => TOKEN, transport: tunnel.transport, only: ['/secret', '/auth/**', '/users/*/card'], plainBaseUrl: '/api' });
  assert.equal(selective.tunnels('/auth/login?x=1'), true);
  assert.equal(selective.tunnels('/users/7/card'), true);
  assert.equal(selective.tunnels('/users/7/card/extra'), false);
  assert.equal(selective.tunnels('/secretive'), false);

  assert.deepEqual(await selective.get('/time'), { plain: '/api/time' });
  assert.equal(wire.length, 0, 'a public call costs no handshake');
  assert.deepEqual(await selective.post('/catalog', { q: 1 }), { plain: '/api/catalog' });
  assert.equal(plain[1].init.body, '{"q":1}');
  assert.equal(plain[1].init.headers['Content-Type'], 'application/json');

  assert.deepEqual(await selective.get('/secret'), { secret: 'pineapple' });
  assert.equal(plain.length, 2);
  assert.equal(wire.filter((w) => w.path === '/pq/call').length, 1);
});

test('enabled: false sends every call as an ordinary request and never handshakes', async () => {
  const sent = [];
  const transport = async (url, init) => { sent.push({ url, init }); return { status: 201, text: async () => JSON.stringify({ ok: url }) }; };
  const off = new VeilgateTunnel({ enabled: false, baseUrl: '/pq', plainBaseUrl: '/api', transport, only: ['/auth/**'] });
  assert.equal(off.tunnels('/auth/login'), false);
  assert.deepEqual(await off.post('/auth/login', { id: 1 }, { headers: { Authorization: 'Bearer t' } }), { ok: '/api/auth/login' });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].init.headers.Authorization, 'Bearer t');
  assert.equal(off.status, null);
});

test('a fully custom handshake profile: client and server agree on paths, header and field names', async () => {
  // Non-default everything. The crypto, records and test vectors are untouched; only the plaintext
  // handshake looks different on the wire. The client and the server share one profile.
  const profile = {
    openPath: '/api/v2/s',
    callPath: '/api/v2/c',
    sessionHeader: 'X-Ctx',
    fields: { v: 'proto', suites: 'algos', pk: 'key', suite: 'algo', sid: 'ticket', ct: 'blob' },
  };
  // minLevel 5 forces a 426 renegotiation for a client that prefers hybrid-768.
  const engine = new VeilgateEngine({ token: TOKEN, minLevel: 5, ...profile });
  const openUrl = `/pq${profile.openPath}`;
  const callUrl = `/pq${profile.callPath}`;
  const wire = [];
  const transport = async (url, init) => {
    const path = new URL(url, 'http://x').pathname;
    const entry = { path, reqBody: Buffer.from(init.body), reqHeaders: init.headers };
    wire.push(entry);
    if (path === openUrl) {
      const r = await engine.hello(JSON.parse(init.body), 'custom-client');
      return mkRes(r.status, Buffer.from(JSON.stringify(r.json)), 'application/json', entry);
    }
    const opened = await engine.open(init.headers['X-Ctx'], Buffer.from(init.body), 'custom-client');
    if (opened.error) return mkRes(opened.error.status, Buffer.from(JSON.stringify(opened.error.json)), 'application/json', entry);
    const inner = await dispatch(opened.method, opened.path, opened.body, opened.headers);
    return mkRes(200, await engine.seal(opened.ctx, inner.status, inner.body), 'application/octet-stream', entry);
  };
  const tunnel = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => TOKEN, transport, suites: ['hybrid-768', 'hybrid-1024'], ...profile });

  // Happy-path round trips, after the 426 renegotiation, prove client and server agree end to end.
  assert.deepEqual((await tunnel.call('GET', '/time')).body, { now: 123 });
  assert.deepEqual(await tunnel.post('/echo', { a: 1 }), { echo: { a: 1 } });
  assert.deepEqual(await tunnel.get('/whoami', { headers: { Authorization: 'Bearer jwt-abc' } }), { auth: 'Bearer jwt-abc' });
  assert.equal(tunnel.status.suite, 'hybrid-1024');

  const opens = wire.filter((w) => w.path === openUrl);
  assert.ok(opens.length >= 2, 'renegotiated after 426 on the custom open path');
  assert.equal(wire.filter((w) => w.path === callUrl).length, 3, 'calls used the custom call path');
  assert.equal(wire.filter((w) => w.path === '/pq/open' || w.path === '/pq/call').length, 0, 'default paths never used');

  // The custom field names are what crossed the wire; the defaults did not.
  const firstReq = JSON.parse(opens[0].reqBody.toString());
  assert.ok('proto' in firstReq && 'algos' in firstReq && 'key' in firstReq, 'request used custom field names');
  assert.ok(!('suites' in firstReq) && !('pk' in firstReq) && !('v' in firstReq), 'request did not use default field names');
  assert.equal(firstReq.proto, 1, 'wire version value is still 1');
  const reneg = JSON.parse(opens[0].res.toString());
  assert.equal(reneg.algo, 'hybrid-1024', '426 body named the suite under the custom field');
  const okRes = JSON.parse(opens[opens.length - 1].res.toString());
  assert.ok('ticket' in okRes && 'blob' in okRes && 'algo' in okRes, 'response used custom field names');
  assert.ok(!('sid' in okRes) && !('ct' in okRes), 'response did not use default field names');

  // The session id travels in the custom header (a round trip could not decrypt otherwise).
  assert.ok(wire.find((w) => w.path === callUrl).reqHeaders['X-Ctx'], 'session id sent under X-Ctx');
});
