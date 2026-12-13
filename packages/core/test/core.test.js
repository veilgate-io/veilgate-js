// The protocol core on its own: suites, byte helpers, key schedule, record layout and path patterns.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  VERSION, TAG, SUITES, DEFAULT_SUITES, suiteByLevel, concat, toB64, fromB64, toB64url, ctrBytes, nonce,
  utf8, fromUtf8, deriveKeys, sealRequest, openResponse, seal, openRaw, AAD_REQ, AAD_RES, glob, pathMatcher,
} from '../src/index.js';

test('suites: ids, levels and key sizes match what the KEMs produce', () => {
  assert.equal(VERSION, 2);
  assert.deepEqual(DEFAULT_SUITES, ['hybrid-768', 'hybrid-1024']);
  assert.deepEqual(suiteByLevel(3).map((s) => s.id), ['hybrid-768', 'hybrid-1024']);
  assert.deepEqual(suiteByLevel(5).map((s) => s.id), ['hybrid-1024']);
  assert.deepEqual(suiteByLevel(6), []);
  for (const suite of Object.values(SUITES)) {
    const kp = suite.kem.keygen();
    assert.equal(kp.publicKey.length, suite.publicKey);
    const enc = suite.kem.encapsulate(kp.publicKey);
    assert.equal(enc.cipherText.length, suite.cipherText);
    assert.deepEqual(suite.kem.decapsulate(enc.cipherText, kp.secretKey), enc.sharedSecret);
  }
});

test('byte helpers', () => {
  const bytes = Uint8Array.from({ length: 70000 }, (_, i) => i % 251);
  assert.deepEqual(fromB64(toB64(bytes)), bytes);
  assert.equal(toB64(bytes), Buffer.from(bytes).toString('base64'));
  assert.equal(toB64url(Uint8Array.from([251, 255, 254])), '-__-');
  assert.deepEqual(concat(Uint8Array.of(1), Uint8Array.of(2, 3)), Uint8Array.of(1, 2, 3));
  assert.deepEqual(ctrBytes(258), Uint8Array.of(0, 0, 0, 0, 0, 0, 1, 2));
  assert.deepEqual(nonce(1), Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1));
  assert.equal(fromUtf8(utf8('세계')), '세계');
});

test('key schedule: deterministic, and bound to the token, the suite and the transcript', async () => {
  const shared = new Uint8Array(32).fill(7);
  const pk = Uint8Array.of(1, 2, 3);
  const ct = Uint8Array.of(4, 5, 6);
  const suite = SUITES['hybrid-768'];
  const chan = async (...args) => Buffer.from((await deriveKeys(...args)).chan).toString('hex');
  const base = await chan(suite, shared, 'token', pk, ct);
  assert.equal(base.length, 64);
  assert.equal(await chan(suite, shared, 'token', pk, ct), base);
  assert.notEqual(await chan(suite, shared, 'other', pk, ct), base);
  assert.notEqual(await chan(SUITES['hybrid-1024'], shared, 'token', pk, ct), base);
  assert.notEqual(await chan(suite, shared, 'token', pk, Uint8Array.of(4, 5, 7)), base);
});

test('records: layout, round trip, and rejection of a wrong counter or a changed byte', async () => {
  const keys = await deriveKeys(SUITES['hybrid-768'], new Uint8Array(32).fill(9), 'token', Uint8Array.of(1), Uint8Array.of(2));
  const msg = { m: 'POST', p: '/orders?x=1', b: { n: 1 }, h: { authorization: 'Bearer t' } };

  const record = await sealRequest(keys, 5, msg);
  assert.deepEqual(record.subarray(0, 8), ctrBytes(5));
  assert.equal(record.length, 8 + utf8(JSON.stringify(msg)).length + TAG);
  assert.deepEqual(JSON.parse(fromUtf8(await openRaw(keys.c2s, 5, AAD_REQ, record.subarray(8)))), msg);
  await assert.rejects(openRaw(keys.c2s, 6, AAD_REQ, record.subarray(8)));
  await assert.rejects(openRaw(keys.s2c, 5, AAD_REQ, record.subarray(8)));

  // A response record as a server builds it: its own counter, bound to the request counter.
  const response = concat(ctrBytes(1), await seal(keys.s2c, 1, concat(AAD_RES, ctrBytes(5)), utf8(JSON.stringify({ s: 201, b: { id: 7 } }))));
  assert.deepEqual(await openResponse(keys, 5, response), { s: 201, b: { id: 7 } });
  await assert.rejects(openResponse(keys, 6, response), 'a response to another request does not open');
  const bent = Uint8Array.from(response); bent[10] ^= 1;
  await assert.rejects(openResponse(keys, 5, bent));
});

test('path patterns', () => {
  assert.ok(glob('/auth/**').test('/auth'));
  assert.ok(glob('/auth/**').test('/auth/a/b'));
  assert.ok(!glob('/auth/**').test('/authx'));
  assert.ok(glob('/users/*/card').test('/users/7/card'));
  assert.ok(!glob('/users/*/card').test('/users/7/8/card'));
  assert.ok(!glob('/a.b').test('/aXb'));
  const match = pathMatcher(['/auth/**', '/users/*/card']);
  assert.equal(match('/auth/login?next=/x'), true);
  assert.equal(match('/users/7/card/extra'), false);
  assert.equal(pathMatcher()('/anything'), false);
});
