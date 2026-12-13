// Where tunnel sessions live. MemorySessionStore serves one process. To share sessions between
// instances, pass your own object with the same async methods as `store`.
//
//   create(sid, data, pendingTtlMs)                      data = { suite, c2s, s2c, chan, authenticated }
//   find(sid)                               -> data | null
//   acceptCounter(sid, counter, seenMax, idleTtlMs) -> boolean   false = replay; true also marks the session authenticated
//   nextOutCounter(sid)                     -> number            1, 2, 3 ... never reused
//   delete(sid)
//   recordFailure(key, windowMs)            -> number            failures counted inside the window
//   failures(key)                           -> number
export class MemorySessionStore {
  #sessions = new Map();
  #pending = new Set();     // sids that have not authenticated yet, oldest first
  #failures = new Map();
  #clock;
  #maxLifetimeMs;
  #maxPending;
  #sweepIntervalMs;
  #sweptAt = -Infinity;

  /**
   * @param {object} [o]
   * @param {() => number} [o.clock]            millisecond clock, for tests
   * @param {number} [o.maxLifetimeMs=86400000] a session is dropped this long after its handshake, however
   *                                            busy it is; the client then handshakes again. 0 = no limit.
   * @param {number} [o.maxPending=10000]       sessions that may wait for their first record at once. A
   *                                            handshake beyond that evicts the oldest waiting one, so a
   *                                            flood of handshakes cannot grow the store. 0 = no limit.
   * @param {number} [o.sweepIntervalMs=5000]   how often expired entries are collected
   */
  constructor({ clock = Date.now, maxLifetimeMs = 24 * 3600_000, maxPending = 10_000, sweepIntervalMs = 5000 } = {}) {
    this.#clock = clock;
    this.#maxLifetimeMs = maxLifetimeMs;
    this.#maxPending = maxPending;
    this.#sweepIntervalMs = sweepIntervalMs;
  }

  async create(sid, data, pendingTtlMs) {
    const now = this.#clock();
    if (now - this.#sweptAt >= this.#sweepIntervalMs) this.#sweep();
    this.#remove(sid);
    this.#sessions.set(sid, { data, expiresAt: now + pendingTtlMs, deadline: this.#maxLifetimeMs > 0 ? now + this.#maxLifetimeMs : Infinity, floor: 0, out: 0, seen: new Set() });
    if (!data.authenticated) {
      this.#pending.add(sid);
      if (this.#maxPending > 0 && this.#pending.size > this.#maxPending) this.#remove(this.#pending.values().next().value);
    }
  }

  async find(sid) { return this.#live(sid)?.data ?? null; }

  async acceptCounter(sid, counter, seenMax, idleTtlMs) {
    const e = this.#live(sid);
    if (!e || counter <= e.floor || e.seen.has(counter)) return false;
    e.seen.add(counter);
    if (e.seen.size > seenMax) {
      const drop = [...e.seen].sort((a, b) => a - b).slice(0, Math.floor(seenMax / 2));
      for (const c of drop) e.seen.delete(c);
      e.floor = drop.at(-1);
    }
    if (!e.data.authenticated) { e.data = { ...e.data, authenticated: true }; this.#pending.delete(sid); }
    e.expiresAt = Math.min(this.#clock() + idleTtlMs, e.deadline);
    return true;
  }

  async nextOutCounter(sid) { const e = this.#live(sid); return e ? ++e.out : null; }

  async delete(sid) { this.#remove(sid); }

  async recordFailure(key, windowMs) {
    const now = this.#clock();
    const f = this.#failures.get(key);
    const next = !f || f.expiresAt <= now ? { count: 1, expiresAt: now + windowMs } : { count: f.count + 1, expiresAt: f.expiresAt };
    this.#failures.set(key, next);
    return next.count;
  }

  async failures(key) { const f = this.#failures.get(key); return !f || f.expiresAt <= this.#clock() ? 0 : f.count; }

  get size() { this.#sweep(); return this.#sessions.size; }

  #remove(sid) { this.#sessions.delete(sid); this.#pending.delete(sid); }

  #live(sid) {
    const e = this.#sessions.get(sid);
    if (!e) return null;
    if (e.expiresAt <= this.#clock()) { this.#remove(sid); return null; }
    return e;
  }

  #sweep() {
    const now = this.#sweptAt = this.#clock();
    for (const [sid, e] of this.#sessions) if (e.expiresAt <= now) this.#remove(sid);
    for (const [key, f] of this.#failures) if (f.expiresAt <= now) this.#failures.delete(key);
  }
}
