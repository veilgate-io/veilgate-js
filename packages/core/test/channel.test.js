// Padding and the WebSocket channel layer of the protocol core.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SUITES, deriveKeys, sealRequest, openRaw, AAD_REQ, utf8, fromUtf8, padJson, DEFAULT_PAD,
  deriveChannelKeys, sealChannel, openChannel, encodeFrame, decodeFrame, encodeClose, decodeClose,
  AAD_WSC, AAD_WSS, FRAME_TEXT, FRAME_CLOSE,
} from '../src/index.js';

test('padding: records come in block sizes and still parse as the same JSON', async () => {
  assert.equal(DEFAULT_PAD, 256);
  assert.equal(padJson(utf8('{}'), 0).length, 2);
  assert.equal(padJson(new Uint8Array(256), 256).length, 256);
  assert.equal(padJson(new Uint8Array(257), 256).length, 512);
  const keys = await deriveKeys(SUITES['hybrid-768'], new Uint8Array(32).fill(9), 'token', Uint8Array.of(1), Uint8Array.of(2));
  const lengths = new Set();
  for (const p of ['/a', '/users/me', '/orders/12345/items?expand=all']) {
    const msg = { m: 'GET', p };
    const record = await sealRequest(keys, 1, msg, 256);
    lengths.add(record.length);
    assert.deepEqual(JSON.parse(fromUtf8(await openRaw(keys.c2s, 1, AAD_REQ, record.subarray(8)))), msg);
  }
  assert.deepEqual([...lengths], [8 + 256 + 16]);
});

test('channel keys depend on the session and on both nonces', async () => {
  const chan = new Uint8Array(32).fill(3);
  const sn = new Uint8Array(16).fill(1), cn = new Uint8Array(16).fill(2);
  const a = await deriveChannelKeys(chan, sn, cn);
  const record = await sealChannel(a.c2s, 1, AAD_WSC, utf8('hi'));
  const same = await deriveChannelKeys(chan, sn, cn);
  assert.equal(fromUtf8(await openChannel(same.c2s, 1, AAD_WSC, record)), 'hi');
  for (const other of [
    await deriveChannelKeys(new Uint8Array(32).fill(4), sn, cn),
    await deriveChannelKeys(chan, new Uint8Array(16).fill(9), cn),
    await deriveChannelKeys(chan, sn, new Uint8Array(16).fill(9)),
  ]) await assert.rejects(openChannel(other.c2s, 1, AAD_WSC, record));
  await assert.rejects(openChannel(a.s2c, 1, AAD_WSC, record), 'the other direction has another key');
  await assert.rejects(openChannel(a.c2s, 1, AAD_WSS, record), 'the other direction has another AAD');
  await assert.rejects(openChannel(a.c2s, 2, AAD_WSC, record), 'a record out of order is refused');
  await assert.rejects(deriveChannelKeys(chan, sn.subarray(1), cn));
});

test('frames: type, payload and padding', () => {
  const f = encodeFrame(FRAME_TEXT, utf8('hello'), 64);
  assert.equal(f.length, 64);
  assert.deepEqual(decodeFrame(f), { type: FRAME_TEXT, payload: utf8('hello') });
  assert.equal(encodeFrame(FRAME_TEXT, utf8('hello')).length, 8);
  assert.equal(encodeFrame(FRAME_TEXT, new Uint8Array(61), 64).length, 64);
  assert.equal(encodeFrame(FRAME_TEXT, new Uint8Array(62), 64).length, 128);
  assert.deepEqual(decodeFrame(encodeFrame(2, new Uint8Array(0), 16)).payload.length, 0);
  assert.throws(() => decodeFrame(Uint8Array.of(1, 0)));
  assert.throws(() => decodeFrame(Uint8Array.of(1, 0, 9, 0)));
  assert.deepEqual(decodeClose(decodeFrame(encodeFrame(FRAME_CLOSE, encodeClose(4001, '끝'), 32)).payload), { code: 4001, reason: '끝' });
  assert.deepEqual(decodeClose(new Uint8Array(0)), { code: 1005, reason: '' });
});
