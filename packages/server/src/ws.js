// WebSockets through the tunnel (SPEC.md §13).
//
//   import { createServer } from 'node:http';
//   import { veilgate, attachWebSocket } from '@veilgate-io/server';
//   const mw = veilgate({ token: process.env.VEILGATE_TOKEN });
//   const server = createServer(app.use(mw));
//   await attachWebSocket(server, mw);            // Fastify: fastify.server, NestJS: app.getHttpServer()
//
// The client opens one WebSocket to {basePath}{wsPath}. Its first record names the WebSocket it
// wants (path, headers, subprotocols); this module opens that one on the application, by default
// on this same server, and relays every message between the two, sealed on the outside and plain
// on the inside. The application's own WebSocket server needs no changes. Requires the `ws` package.
import crypto from 'node:crypto';
import { VeilgateEngine, HOP_HEADERS } from './engine.js';

const NONCE = 16;
const TAG = 16;
const AAD_WSC = Buffer.from('wsc');
const AAD_WSS = Buffer.from('wss');
const INFO = Buffer.from('veilgate v2 ws');
const FRAME_TEXT = 1, FRAME_BINARY = 2, FRAME_CLOSE = 3;
const CLOSE_BAD_FRAME = 4400, CLOSE_SESSION = 4401, CLOSE_UNAUTHORIZED = 4403, CLOSE_LOCKED = 4429, CLOSE_UPSTREAM = 4502;
/** Headers of the outer upgrade request that describe that connection, not the inner one. */
const UPGRADE_HEADERS = new Set(['upgrade', 'sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol', 'sec-websocket-accept']);

const nonce = (ctr) => { const n = Buffer.alloc(12); n.writeBigUInt64BE(BigInt(ctr), 4); return n; };

function channelKeys(chan, sn, cn) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', chan, Buffer.concat([sn, cn]), INFO, 64));
  return { c2s: okm.subarray(0, 32), s2c: okm.subarray(32, 64) };
}
function seal(key, ctr, aad, plain) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce(ctr));
  c.setAAD(aad);
  const head = Buffer.alloc(8);
  head.writeBigUInt64BE(BigInt(ctr));
  return Buffer.concat([head, c.update(plain), c.final(), c.getAuthTag()]);
}
/** Opens a record that must carry exactly the counter `ctr`; throws otherwise. */
function open(key, ctr, aad, record) {
  if (record.length < 8 + TAG || record.readBigUInt64BE(0) !== BigInt(ctr)) throw new Error('unexpected counter');
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce(ctr));
  d.setAAD(aad);
  d.setAuthTag(record.subarray(record.length - TAG));
  return Buffer.concat([d.update(record.subarray(8, record.length - TAG)), d.final()]);
}
function padJson(bytes, block) {
  if (!(block > 1) || bytes.length % block === 0) return bytes;
  const out = Buffer.alloc(Math.ceil(bytes.length / block) * block, 0x20);
  bytes.copy(out);
  return out;
}
function encodeFrame(type, payload, block) {
  const body = 3 + payload.length;
  const pad = block > 1 ? Math.min(65535, (block - (body % block)) % block) : 0;
  const out = Buffer.alloc(body + pad);
  out[0] = type;
  out.writeUInt16BE(pad, 1);
  payload.copy(out, 3);
  return out;
}
function decodeFrame(plain) {
  if (plain.length < 3) throw new Error('frame too short');
  const pad = plain.readUInt16BE(1);
  if (3 + pad > plain.length) throw new Error('bad frame padding');
  return { type: plain[0], payload: plain.subarray(3, plain.length - pad) };
}
/** A close code an application may send (RFC 6455 §7.4): 1000, or 3000-4999. Anything else becomes 1000. */
const sendable = (code) => (code === 1000 || (code >= 3000 && code <= 4999) ? code : 1000);

/**
 * Serve the tunnel's WebSocket endpoint on a Node HTTP(S) server.
 *
 * @param {import('node:http').Server} server
 * @param {VeilgateEngine | {engine: VeilgateEngine} | import('./engine.js').VeilgateOptions} target
 *        the engine, the middleware returned by `veilgate()`, or options for a new engine
 * @param {object} [o]
 * @param {string} [o.upstream]  where the application's WebSocket server listens, e.g. 'ws://127.0.0.1:3000'.
 *                               Default: this server itself, over loopback.
 * @param {number} [o.connectTimeoutMs=10000]  how long the client has to send its first record, and
 *                               the application to accept the connection
 * @returns {Promise<{ engine: VeilgateEngine, connections: Set<object>, close(): void }>}
 */
export async function attachWebSocket(server, target, o = {}) {
  const engine = target instanceof VeilgateEngine ? target : target?.engine instanceof VeilgateEngine ? target.engine : new VeilgateEngine(target);
  const connections = new Set();
  if (!engine.enabled) return { engine, connections, close() {} };
  let WS;
  try { WS = await import('ws'); } catch { throw new Error('veilgate: attachWebSocket() needs the "ws" package (npm install ws)'); }
  const { WebSocketServer, WebSocket } = WS.default?.WebSocketServer ? WS.default : WS;
  const wss = new WebSocketServer({ noServer: true, maxPayload: engine.maxBodySize + 64, perMessageDeflate: false });
  const timeoutMs = o.connectTimeoutMs ?? 10_000;

  // Take the upgrade before any other listener sees it: a second WebSocket server attached to the
  // same HTTP server would otherwise answer our path with 400.
  const emit = server.emit;
  server.emit = function veilgateEmit(event, req, socket, head) {
    if (event === 'upgrade' && String(req.url).split('?')[0] === engine.wsPath) {
      wss.handleUpgrade(req, socket, head, (ws) => serve(ws, req));
      return true;
    }
    return emit.apply(this, arguments);
  };

  function serve(outer, req) {
    const client = engine.clientKey?.(req) ?? req.socket?.remoteAddress ?? 'unknown';
    const sn = crypto.randomBytes(NONCE);
    let keys = null;        // set once the first record opened
    let inner = null;       // the application's WebSocket
    let inCtr = 0, outCtr = 0, closed = false;
    const conn = { outer, get inner() { return inner; } };
    connections.add(conn);

    const end = (code, reason) => {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      connections.delete(conn);
      try { outer.close(code, reason); } catch { outer.terminate(); }
      if (inner && inner.readyState <= 1) { try { inner.close(1001); } catch { inner.terminate(); } }
    };
    const timer = setTimeout(() => end(keys ? CLOSE_UPSTREAM : CLOSE_BAD_FRAME, 'timeout'), timeoutMs);
    const sendRecord = (plain) => { if (!closed && outer.readyState === 1) outer.send(seal(keys.s2c, ++outCtr, AAD_WSS, plain)); };
    const sendFrame = (type, payload) => sendRecord(encodeFrame(type, payload, engine.pad));
    const sendJson = (value) => sendRecord(padJson(Buffer.from(JSON.stringify(value)), engine.pad));

    async function connect(first) {
      // first = cn(16) ‖ sidLength(1) ‖ sid ‖ record
      if (first.length < NONCE + 1) return end(CLOSE_BAD_FRAME, 'bad_request');
      const sidEnd = NONCE + 1 + first[NONCE];
      if (first[NONCE] === 0 || first[NONCE] > 64 || first.length < sidEnd + 8 + TAG) return end(CLOSE_BAD_FRAME, 'bad_request');
      if (await engine.locked(client)) return end(CLOSE_LOCKED, 'locked');
      const found = await engine.findSession(first.subarray(NONCE + 1, sidEnd).toString('latin1'));
      if (!found) return end(CLOSE_SESSION, 'pq_session');
      const record = first.subarray(sidEnd);
      let plain = null;
      for (const candidate of found) {
        const k = channelKeys(candidate.session.chan, sn, first.subarray(0, NONCE));
        try { plain = open(k.c2s, 1, AAD_WSC, record); keys = k; break; } catch { /* try the next token generation */ }
      }
      if (!plain) {
        await engine.store.recordFailure(client, engine.lockMs);
        return end(CLOSE_UNAUTHORIZED, 'unauthorized');
      }
      inCtr = 1;
      let msg;
      try { msg = JSON.parse(plain.toString('utf8')); } catch { msg = null; }
      const path = String(msg?.p ?? '');
      if (!msg || !path.startsWith('/') || path.startsWith('//') || path.split('?')[0] === engine.wsPath) {
        sendJson({ s: 400 });
        return end(CLOSE_BAD_FRAME, 'bad_request');
      }
      const headers = {};
      if (engine.inheritHeaders) {
        for (const [k, v] of Object.entries(req.headers)) {
          if (!HOP_HEADERS.has(k) && !UPGRADE_HEADERS.has(k) && k !== engine.sessionHeader) headers[k] = v;
        }
      }
      if (msg.h && typeof msg.h === 'object') {
        for (const [k, v] of Object.entries(msg.h)) {
          const name = k.toLowerCase();
          if (!HOP_HEADERS.has(name) && !UPGRADE_HEADERS.has(name) && name !== engine.sessionHeader && v !== null && typeof v !== 'object') headers[name] = String(v);
        }
      }
      const protocols = Array.isArray(msg.pr) ? msg.pr.map(String) : [];
      const base = (o.upstream ?? `${req.socket.encrypted ? 'wss' : 'ws'}://127.0.0.1:${req.socket.localPort}`).replace(/\/$/, '');
      inner = new WebSocket(`${base}${path}`, protocols, { headers, perMessageDeflate: false, maxPayload: engine.maxBodySize, handshakeTimeout: timeoutMs });
      inner.on('open', () => {
        clearTimeout(timer);
        const accepted = { s: 101 };
        if (inner.protocol) accepted.pr = inner.protocol;
        sendJson(accepted);
      });
      inner.on('unexpected-response', (_req, res) => { sendJson({ s: res.statusCode }); res.resume(); end(CLOSE_UPSTREAM, 'refused'); });
      inner.on('message', (data, isBinary) => sendFrame(isBinary ? FRAME_BINARY : FRAME_TEXT, Buffer.isBuffer(data) ? data : Buffer.concat([].concat(data))));
      inner.on('close', (code, reason) => {
        if (closed) return;
        const head = Buffer.alloc(2);
        head.writeUInt16BE(code || 1005);
        sendFrame(FRAME_CLOSE, Buffer.concat([head, Buffer.from(reason ?? '')]));
        end(1000, '');
      });
      inner.on('error', () => { if (!closed && inner.readyState !== 1) { sendJson({ s: 502 }); end(CLOSE_UPSTREAM, 'upstream'); } });
    }

    function relay(record) {
      let frame;
      try { frame = decodeFrame(open(keys.c2s, ++inCtr, AAD_WSC, record)); } catch { return end(CLOSE_BAD_FRAME, 'bad_record'); }
      if (!inner || inner.readyState !== 1) return end(CLOSE_BAD_FRAME, 'not_open');
      if (frame.type === FRAME_TEXT) inner.send(frame.payload.toString('utf8'));
      else if (frame.type === FRAME_BINARY) inner.send(frame.payload, { binary: true });
      else if (frame.type === FRAME_CLOSE) {
        closed = true;
        clearTimeout(timer);
        connections.delete(conn);
        const code = frame.payload.length >= 2 ? frame.payload.readUInt16BE(0) : 1000;
        try { inner.close(sendable(code), frame.payload.subarray(2).toString('utf8')); } catch { inner.terminate(); }
        outer.close(1000, '');
      } else end(CLOSE_BAD_FRAME, 'bad_frame');
    }

    // Messages are handled strictly one after another: the first one involves the session store.
    let chain = Promise.resolve();
    outer.on('message', (data, isBinary) => {
      const bytes = Buffer.isBuffer(data) ? data : Buffer.concat([].concat(data));
      chain = chain.then(() => {
        if (closed) return undefined;
        if (!isBinary) return end(CLOSE_BAD_FRAME, 'bad_frame');
        return keys ? relay(bytes) : connect(bytes);
      }).catch(() => end(CLOSE_BAD_FRAME, 'error'));
    });
    outer.on('close', () => end(1000, ''));
    outer.on('error', () => end(CLOSE_BAD_FRAME, 'error'));
    outer.send(sn);
  }

  return {
    engine,
    connections,
    close() {
      server.emit = emit;
      for (const c of [...connections]) { c.outer.terminate(); c.inner?.terminate(); }
      wss.close();
    },
  };
}
