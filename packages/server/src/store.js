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
  #failures = new Map();
  #clock;

  constructor({ clock = Date.now } = {}) { this.#clock = clock; }

  async create(sid, data, pendingTtlMs) {
    this.#sweep();
    this.#sessions.set(sid, { data, expiresAt: this.#clock() + pendingTtlMs, floor: 0, out: 0, seen: new Set() });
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
    if (!e.data.authenticated) e.data = { ...e.data, authenticated: true };
    e.expiresAt = this.#clock() + idleTtlMs;
    return true;
  }

  async nextOutCounter(sid) { const e = this.#live(sid); return e ? ++e.out : null; }

  async delete(sid) { this.#sessions.delete(sid); }

  async recordFailure(key, windowMs) {
    const now = this.#clock();
    const f = this.#failures.get(key);
    const next = !f || f.expiresAt <= now ? { count: 1, expiresAt: now + windowMs } : { count: f.count + 1, expiresAt: f.expiresAt };
    this.#failures.set(key, next);
    return next.count;
  }

  async failures(key) { const f = this.#failures.get(key); return !f || f.expiresAt <= this.#clock() ? 0 : f.count; }

  get size() { this.#sweep(); return this.#sessions.size; }

  #live(sid) {
    const e = this.#sessions.get(sid);
    if (!e) return null;
    if (e.expiresAt <= this.#clock()) { this.#sessions.delete(sid); return null; }
    return e;
  }

  #sweep() {
    const now = this.#clock();
    for (const [sid, e] of this.#sessions) if (e.expiresAt <= now) this.#sessions.delete(sid);
    for (const [key, f] of this.#failures) if (f.expiresAt <= now) this.#failures.delete(key);
  }
}
