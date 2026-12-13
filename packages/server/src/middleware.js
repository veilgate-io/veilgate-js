// Veilgate for Node's http server, Express and anything else that speaks (req, res, next).
//
//   import { veilgate } from '@veilgate-io/server';
//   app.use(veilgate({ token: process.env.VEILGATE_TOKEN }));       // Express: before your routes
//   createServer((req, res) => mw(req, res, () => handler(req, res)));  // plain Node
//
// A tunnelled call is restored in place: method, url, headers and body become those of the inner
// request and `next()` runs, so routes, guards and handlers see an ordinary request. Whatever they
// write is buffered and sent back as one sealed record.
import { Readable } from 'node:stream';
import { VeilgateEngine, MAX_HELLO_BYTES, MIN_RECORD, SID_BYTES } from './engine.js';

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(Object.assign(new Error('too large'), { tooLarge: true })); req.destroy?.(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** A plaintext answer: a JSON body, or the bare status when `json` is null. */
function sendJson(res, status, json, headers = {}) {
  if (json === null || json === undefined) {
    res.writeHead(status, { ...headers, 'Content-Length': 0, 'Cache-Control': 'no-store' });
    return res.end();
  }
  const bytes = Buffer.from(JSON.stringify(json));
  res.writeHead(status, { ...headers, 'Content-Type': 'application/json', 'Content-Length': bytes.length, 'Cache-Control': 'no-store' });
  res.end(bytes);
}
function sendBytes(res, status, bytes, headers = {}) {
  res.writeHead(status, { ...headers, 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length, 'Cache-Control': 'no-store' });
  res.end(bytes);
}

/** Make `req` look and read like the inner request. */
function restoreRequest(req, inner, engine) {
  // A raw body (a file, a multipart form) is handed on byte for byte; a JSON value is serialised.
  const bytes = inner.raw ?? (inner.body === undefined ? null : Buffer.from(JSON.stringify(inner.body)));
  // Strict mode: nothing of the outer request reaches the application except its Host.
  const headers = engine.inheritHeaders ? { ...req.headers } : (req.headers.host ? { host: req.headers.host } : {});
  for (const h of [engine.sessionHeader, 'content-length', 'content-type', 'transfer-encoding', 'accept-encoding']) delete headers[h];
  Object.assign(headers, inner.headers);
  if (bytes) {
    headers['content-type'] ??= inner.raw ? 'application/octet-stream' : 'application/json';
    headers['content-length'] = String(bytes.length);
  }
  req.method = inner.method;
  req.url = inner.path;
  if ('originalUrl' in req) req.originalUrl = inner.path;
  req.headers = headers;
  req.rawHeaders = Object.entries(headers).flat();
  // Parsed body for frameworks with body parsers (Express, NestJS): they see it as already parsed.
  // A raw body is left to the application's own parser (multer, express.raw, ...), which reads the stream.
  if (inner.raw) { delete req.body; delete req._body; } else { req.body = inner.body; req._body = true; }
  // Raw stream for handlers that read the request themselves.
  const source = Readable.from(bytes ? [bytes] : []);
  for (const m of ['on', 'once', 'addListener', 'prependListener', 'removeListener', 'off', 'pipe', 'unpipe', 'read', 'resume', 'pause', 'setEncoding']) {
    req[m] = (...args) => { const out = source[m](...args); return out === source ? req : out; };
  }
  req[Symbol.asyncIterator] = () => source[Symbol.asyncIterator]();
  // The outer request has been read to its end; the restored one has not. Body parsers ask.
  for (const name of ['readable', 'readableEnded', 'readableLength', 'readableFlowing']) {
    Object.defineProperty(req, name, { configurable: true, get: () => source[name] });
  }
}

/** Buffer everything the application writes; hand it to `done(status, bytes)` once it ends. */
function captureResponse(res, done) {
  const original = { writeHead: res.writeHead, write: res.write, end: res.end };
  const chunks = [];
  let ended = false;
  const push = (chunk, encoding) => { if (chunk != null && chunk.length) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8')); };
  res.writeHead = (status, message, headers) => {
    res.statusCode = status;
    const h = typeof message === 'object' && message !== null ? message : headers;
    if (Array.isArray(h)) { for (let i = 0; i + 1 < h.length; i += 2) res.setHeader(h[i], h[i + 1]); }
    else if (h) for (const [k, v] of Object.entries(h)) res.setHeader(k, v);
    return res;
  };
  res.write = (chunk, encoding, cb) => { push(chunk, encoding); (typeof encoding === 'function' ? encoding : cb)?.(); return true; };
  res.end = (chunk, encoding, cb) => {
    if (ended) return res;
    ended = true;
    if (typeof chunk === 'function') { cb = chunk; chunk = null; }
    push(chunk, encoding);
    Object.assign(res, original);
    done(res.statusCode, Buffer.concat(chunks)).then(() => (typeof encoding === 'function' ? encoding : cb)?.(), (e) => res.destroy(e));
    return res;
  };
  if (typeof res.flushHeaders === 'function') res.flushHeaders = () => {};
}

/** @param {import('./engine.js').VeilgateOptions} options */
export function veilgate(options) {
  const engine = options instanceof VeilgateEngine ? options : new VeilgateEngine(options);
  const middleware = async (req, res, next) => {
    if (!engine.enabled) return next();
    const path = String(req.originalUrl ?? req.url).split('?')[0];
    const isHello = path === engine.openPath;
    if (!isHello && path !== engine.callPath) {
      // Sensitive endpoints may be declared tunnel-only: refuse them in plaintext.
      if (engine.isProtected(path)) return sendJson(res, 403, null);   // no body: nothing says why
      return next();
    }
    const cors = engine.corsHeaders(req.headers.origin);
    try {
      if (req.method === 'OPTIONS') { res.writeHead(204, { ...cors, ...engine.preflightHeaders }); return res.end(); }
      if (req.method !== 'POST') return sendJson(res, 405, engine.errorBody('method_not_allowed'), cors);
      const client = engine.clientKey?.(req) ?? req.socket?.remoteAddress ?? 'unknown';

      if (isHello) {
        const raw = Buffer.isBuffer(req.body) ? req.body : await readBody(req, MAX_HELLO_BYTES);
        const r = await engine.hello(raw, client);
        return r.bytes ? sendBytes(res, r.status, r.bytes, cors) : sendJson(res, r.status, r.json, cors);
      }

      const record = Buffer.isBuffer(req.body) ? req.body : await readBody(req, engine.maxBodySize + MIN_RECORD + SID_BYTES);
      const opened = await engine.open(req.headers[engine.sessionHeader], record, client);
      if (opened.error) return sendJson(res, opened.error.status, opened.error.json, cors);

      const sendSealed = async (status, bodyValue) => {
        // The application's headers travel inside the record; only `outerHeaders` and CORS stay outside.
        const { inner, outer } = engine.splitHeaders(res.getHeaders());
        for (const name of res.getHeaderNames()) if (!(name in outer)) res.removeHeader(name);
        const sealed = await engine.seal(opened.ctx, status, bodyValue, inner);
        res.writeHead(200, { ...cors, 'Content-Type': 'application/octet-stream', 'Content-Length': sealed.length, 'Cache-Control': 'no-store' });
        res.end(sealed);
      };
      if (opened.invalid) return sendSealed(400, { error: 'bad_request' });

      restoreRequest(req, opened, engine);
      captureResponse(res, (status, bytes) => sendSealed(status, VeilgateEngine.bodyValue(bytes, res.getHeader('content-type'))));
      return next();
    } catch (e) {
      if (e?.tooLarge) return sendJson(res, 413, engine.errorBody('too_large'), cors);
      if (typeof next === 'function' && next.length) return next(e);
      if (!res.headersSent) return sendJson(res, 500, engine.errorBody('veilgate_error'), cors);
      res.destroy(e);
    }
  };
  middleware.engine = engine;
  return middleware;
}

/** Wrap a plain Node request listener: `createServer(withVeilgate(options, handler))`. */
export function withVeilgate(options, handler) {
  const mw = veilgate(options);
  return (req, res) => mw(req, res, () => handler(req, res));
}
