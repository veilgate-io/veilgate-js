import test from 'node:test';
import assert from 'node:assert/strict';
import { MemorySessionStore } from '../src/store.js';

const data = { suite: 'hybrid-768', c2s: Buffer.alloc(32), s2c: Buffer.alloc(32), chan: Buffer.alloc(32), authenticated: false };
const MIN = 60_000, HOUR = 3600_000;

function store(options = {}) {
  let now = 1_000;
  const s = new MemorySessionStore({ clock: () => now, ...options });
  return { s, advance: (ms) => { now += ms; } };
}

test('a pending session expires, an authenticated one lives for the idle time', async () => {
  const { s, advance } = store();
  await s.create('a', data, MIN);
  await s.create('b', data, MIN);
  assert.equal(await s.acceptCounter('b', 1, 1024, HOUR), true);
  assert.equal((await s.find('b')).authenticated, true);
  advance(MIN);
  assert.equal(await s.find('a'), null);
  assert.ok(await s.find('b'));
  advance(HOUR);
  assert.equal(await s.find('b'), null);
});

test('a session ends at its maximum lifetime however busy it is', async () => {
  const { s, advance } = store({ maxLifetimeMs: 3 * HOUR });
  await s.create('a', data, MIN);
  for (let i = 1; i <= 5; i++) {            // one record every 30 minutes keeps it from going idle
    assert.equal(await s.acceptCounter('a', i, 1024, HOUR), true);
    advance(HOUR / 2);
  }
  assert.ok(await s.find('a'));             // 2.5 h old
  assert.equal(await s.acceptCounter('a', 6, 1024, HOUR), true);
  advance(HOUR / 2);                        // 3 h old: gone although a record arrived 30 minutes ago
  assert.equal(await s.find('a'), null);
  assert.equal(await s.acceptCounter('a', 7, 1024, HOUR), false);
  assert.equal(await s.nextOutCounter('a'), null);
});

test('maxLifetimeMs: 0 removes the limit', async () => {
  const { s, advance } = store({ maxLifetimeMs: 0 });
  await s.create('a', data, MIN);
  for (let i = 1; i <= 60; i++) { assert.equal(await s.acceptCounter('a', i, 1024, HOUR), true); advance(HOUR / 2); }
  assert.ok(await s.find('a'));
});

test('a flood of handshakes evicts the oldest waiting sessions, never an authenticated one', async () => {
  const { s } = store({ maxPending: 3 });
  await s.create('live', data, MIN);
  assert.equal(await s.acceptCounter('live', 1, 1024, HOUR), true);
  for (const sid of ['p1', 'p2', 'p3', 'p4', 'p5']) await s.create(sid, data, MIN);
  assert.equal(s.size, 4);                  // 'live' and the three newest pending
  assert.equal(await s.find('p1'), null);
  assert.equal(await s.find('p2'), null);
  for (const sid of ['live', 'p3', 'p4', 'p5']) assert.ok(await s.find(sid), sid);
  // A session that authenticates leaves the waiting list and is no longer a candidate.
  assert.equal(await s.acceptCounter('p3', 1, 1024, HOUR), true);
  for (const sid of ['p6', 'p7', 'p8']) await s.create(sid, data, MIN);
  assert.ok(await s.find('p3'));
  assert.equal(await s.find('p4'), null);
  assert.equal(await s.find('p5'), null);
});

test('expired sessions are collected between sweeps without scanning on every handshake', async () => {
  const { s, advance } = store({ sweepIntervalMs: 5000, maxPending: 0 });
  for (let i = 0; i < 100; i++) await s.create(`s${i}`, data, 1000);
  advance(2000);                            // all expired, last sweep 2 s ago
  await s.create('x', data, 1000);
  assert.equal(await s.find('s0'), null);   // an expired session is never served, swept or not
  advance(5000);
  await s.create('y', data, 1000);          // the interval has passed: this handshake sweeps
  assert.equal(s.size, 1);
});

test('replays, out counters and failures', async () => {
  const { s, advance } = store();
  await s.create('s', data, MIN);
  for (const [ctr, ok] of [[1, true], [1, false], [3, true], [2, true], [4, true], [5, true], [2, false], [1, false], [6, true]]) {
    assert.equal(await s.acceptCounter('s', ctr, 4, HOUR), ok, `counter ${ctr}`);
  }
  assert.equal(await s.nextOutCounter('s'), 1);
  assert.equal(await s.nextOutCounter('s'), 2);
  assert.equal(await s.recordFailure('1.2.3.4', 15 * MIN), 1);
  assert.equal(await s.recordFailure('1.2.3.4', 15 * MIN), 2);
  assert.equal(await s.failures('1.2.3.4'), 2);
  advance(16 * MIN);
  assert.equal(await s.failures('1.2.3.4'), 0);
});
