// Shared by the server and NestJS tests: the real client over real HTTP, with every byte recorded.
import assert from 'node:assert/strict';
import { VeilgateTunnel, VeilgateError } from '@veilgate-io/client';

export const TOKEN = 'interop-token-0123456789abcdef0123456789';

/** A fetch that records what crossed the wire. */
export function recordingFetch() {
  const wire = [];
  const transport = async (url, init = {}) => {
    const res = await fetch(url, init);
    const buf = Buffer.from(await res.clone().arrayBuffer());
    wire.push({ url: String(url), reqBody: init.body ? Buffer.from(init.body) : Buffer.alloc(0), reqHeaders: init.headers || {}, status: res.status, res: buf });
    return res;
  };
  return { wire, transport };
}

export function client(base, opts = {}) {
  const { wire, transport } = recordingFetch();
  const tunnel = new VeilgateTunnel({ baseUrl: `${base}/pq`, plainBaseUrl: base, getToken: () => TOKEN, transport, ...opts });
  return { tunnel, wire };
}

/**
 * The behaviour every server adapter must show. The application under test must serve:
 *   ANY  /api/echo    -> { method, query, auth, contentType, body }
 *   GET  /api/text    -> text/plain 'plain 텍스트'
 *   GET  /api/empty   -> 204
 *   GET  /api/secret  -> { secret: 'pineapple' }
 *   GET  /api/teapot  -> 418 { error: 'teapot' }
 * and be configured with protectedPaths ['/api/secret'].
 */
export async function conformance(t, base) {
  await t.test('both suites: method, query, headers and body are restored', async () => {
    for (const suites of [['hybrid-768'], ['hybrid-1024']]) {
      const { tunnel, wire } = client(base, { suites });
      const r = await tunnel.post('/api/echo?x=1&y=%ED%95%9C', { hello: '세계', n: 42 }, { headers: { Authorization: 'Bearer jwt-abc' } });
      assert.equal(r.method, 'POST');
      assert.equal(r.query, '?x=1&y=%ED%95%9C');
      assert.equal(r.auth, 'Bearer jwt-abc');
      assert.match(r.contentType, /^application\/json/);
      assert.deepEqual(r.body, { hello: '세계', n: 42 });
      assert.equal(tunnel.status.suite, suites[0]);
      const all = wire.map((w) => w.reqBody.toString('latin1') + w.res.toString('latin1')).join('');
      assert.ok(!all.includes(TOKEN) && !all.includes('jwt-abc') && !all.includes('/api/echo') && !all.includes('hello'), 'nothing readable on the wire');
    }
  });

  await t.test('GET without a body, text, empty and error responses', async () => {
    const { tunnel } = client(base);
    const g = await tunnel.get('/api/echo');
    assert.equal(g.method, 'GET');
    assert.equal(g.body, null);
    assert.equal(await tunnel.get('/api/text'), 'plain 텍스트');
    const empty = await tunnel.call('GET', '/api/empty');
    assert.deepEqual([empty.status, empty.body], [204, undefined]);
    const teapot = await tunnel.call('GET', '/api/teapot');
    assert.deepEqual([teapot.status, teapot.body], [418, { error: 'teapot' }]);
    assert.match(teapot.headers['content-type'], /^application\/json/, 'response headers arrive inside the record');
    assert.equal((await tunnel.call('GET', '/api/nowhere')).status, 404);
  });

  await t.test('concurrent calls share one handshake', async () => {
    const { tunnel, wire } = client(base);
    const out = await Promise.all(Array.from({ length: 8 }, (_, i) => tunnel.post('/api/echo', { i })));
    assert.deepEqual(out.map((o) => o.body.i), [0, 1, 2, 3, 4, 5, 6, 7]);
    assert.equal(wire.filter((w) => w.url.endsWith('/pq/open')).length, 1);
  });

  await t.test('protected path: refused in plaintext, served through the tunnel', async () => {
    const plain = await fetch(`${base}/api/secret`);
    assert.equal(plain.status, 403);
    assert.equal(await plain.text(), '', 'a bare 403: nothing says why');
    const { tunnel } = client(base);
    assert.deepEqual(await tunnel.get('/api/secret'), { secret: 'pineapple' });
    assert.equal((await fetch(`${base}/api/text`)).status, 200, 'unprotected paths stay reachable in plaintext');
  });

  await t.test('replayed record -> 409, tampered record -> 401', async () => {
    const { tunnel, wire } = client(base);
    await tunnel.get('/api/text');
    const sent = wire.find((w) => w.url.endsWith('/pq/call'));
    const again = (body) => fetch(sent.url, { method: 'POST', headers: sent.reqHeaders, body });
    const replay = await again(sent.reqBody);
    assert.equal(replay.status, 409);
    assert.deepEqual(await replay.json(), { error: 'pq_replay' });
    const bent = Buffer.from(sent.reqBody); bent[16 + 12] ^= 1;   // past the session id and the counter
    assert.equal((await again(bent)).status, 401);
    assert.equal(await tunnel.get('/api/text'), 'plain 텍스트', 'the session survives someone else\'s garbage');
  });
}

/** Run last: it locks this client address out. */
export async function lockout(t, base) {
  await t.test('a wrong token cannot open the tunnel, and repeated failures lock the client out', async () => {
    const { tunnel } = client(base, { getToken: () => 'wrong-token' });
    await assert.rejects(tunnel.get('/api/text'), (e) => e instanceof VeilgateError && e.status === 401);
    for (let i = 0; i < 12; i++) await tunnel.get('/api/text').catch(() => {});
    await assert.rejects(tunnel.get('/api/text'), (e) => e instanceof VeilgateError && e.status === 429);
  });
}

export const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`)));
