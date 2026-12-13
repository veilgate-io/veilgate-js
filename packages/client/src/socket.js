// A WebSocket through the tunnel (SPEC.md §13). Created by `tunnel.webSocket(path)`; it looks and
// behaves like a browser WebSocket (events, readyState, send, close), but every message crosses
// the network as one sealed record and the path, headers and subprotocols are never visible.
import {
  concat, utf8, fromUtf8, padJson, deriveChannelKeys, sealChannel, openChannel, encodeFrame, decodeFrame,
  encodeClose, decodeClose, AAD_WSC, AAD_WSS, CHANNEL_NONCE, FRAME_TEXT, FRAME_BINARY, FRAME_CLOSE,
  CLOSE_SESSION, CLOSE_UNAUTHORIZED,
} from '@veilgate-io/core';

const CONNECTING = 0, OPEN = 1, CLOSING = 2, CLOSED = 3;

function event(type, props) { return Object.assign(new Event(type), props); }

/** Turn the tunnel's base URL into the ws:// or wss:// URL of its WebSocket endpoint. */
export function socketUrl(base, wsPath) {
  let url = `${base}${wsPath}`;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) {
    const here = globalThis.location?.href;
    if (!here) throw new Error('veilgate: webSocket() needs an absolute baseUrl outside a browser');
    url = new URL(url, here).href;
  }
  return url.replace(/^http/i, 'ws');
}

export class VeilgateSocket extends EventTarget {
  static CONNECTING = CONNECTING;
  static OPEN = OPEN;
  static CLOSING = CLOSING;
  static CLOSED = CLOSED;

  #host; #connect; #ws = null; #session = null; #keys = null;
  #stage = 0;            // 0 waiting for the server nonce, 1 waiting for the answer, 2 open
  #inCtr = 0; #outCtr = 0;
  #inbound = Promise.resolve(); #outbound = Promise.resolve();
  #remoteClose = null; #localClose = null; #closeTimer = null; #attempt = 0;

  /**
   * @param {object} host  what the tunnel provides: { url, WebSocket, pad, ensure(), forget(session) }
   * @param {string} path  path and query of the application's WebSocket, e.g. '/chat?room=1'
   * @param {object} [o]
   * @param {string | string[]} [o.protocols]  subprotocols to offer to the application
   * @param {Record<string, string>} [o.headers]  headers for the application's handshake (e.g. Authorization)
   */
  constructor(host, path, { protocols = [], headers } = {}) {
    super();
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) throw new TypeError('path must start with a single "/"');
    this.#host = host;
    this.#connect = { p: path };
    if (headers && Object.keys(headers).length) this.#connect.h = headers;
    const offered = [].concat(protocols).map(String);
    if (offered.length) this.#connect.pr = offered;
    this.url = path;
    this.readyState = CONNECTING;
    this.protocol = '';
    this.extensions = '';
    this.binaryType = 'arraybuffer';
    this.onopen = this.onmessage = this.onclose = this.onerror = null;
    this.#start();
  }

  get CONNECTING() { return CONNECTING; }
  get OPEN() { return OPEN; }
  get CLOSING() { return CLOSING; }
  get CLOSED() { return CLOSED; }
  get bufferedAmount() { return this.#ws?.bufferedAmount ?? 0; }

  #emit(ev) {
    try { this[`on${ev.type}`]?.call(this, ev); } catch (e) { queueMicrotask(() => { throw e; }); }
    this.dispatchEvent(ev);
  }

  async #start() {
    try {
      this.#session = await this.#host.ensure();
      if (this.readyState !== CONNECTING) return;
      this.#stage = 0; this.#inCtr = 0; this.#outCtr = 0; this.#keys = null;
      const ws = this.#ws = new this.#host.WebSocket(this.#host.url);
      ws.binaryType = 'arraybuffer';
      ws.onmessage = (ev) => {
        this.#inbound = this.#inbound.then(() => (ws === this.#ws ? this.#receive(ev.data) : undefined)).catch(() => this.#fail());
      };
      ws.onclose = (ev) => { this.#inbound = this.#inbound.then(() => this.#closed(ws, ev)); };
      ws.onerror = () => {};   // a close event always follows and carries the outcome
    } catch (e) {
      // The handshake failed: report it with the close code the server would have used.
      this.#finish(e?.code === 'unauthorized' ? 4403 : e?.status === 429 ? 4429 : 1006, '', false, true);
    }
  }

  async #receive(data) {
    if (typeof data === 'string') throw new Error('unexpected text frame');
    const bytes = new Uint8Array(data);
    if (this.#stage === 0) {
      if (bytes.length !== CHANNEL_NONCE) throw new Error('bad server nonce');
      const cn = crypto.getRandomValues(new Uint8Array(CHANNEL_NONCE));
      this.#keys = await deriveChannelKeys(this.#session.keys.chan, bytes, cn);
      const sid = utf8(this.#session.sid);
      const record = await sealChannel(this.#keys.c2s, ++this.#outCtr, AAD_WSC, padJson(utf8(JSON.stringify(this.#connect)), this.#host.pad));
      this.#ws.send(concat(cn, Uint8Array.of(sid.length), sid, record));
      this.#stage = 1;
    } else if (this.#stage === 1) {
      const answer = JSON.parse(fromUtf8(await openChannel(this.#keys.s2c, ++this.#inCtr, AAD_WSS, bytes)));
      if (answer.s !== 101) {
        // The application refused the WebSocket (answer.s is its HTTP status).
        this.#remoteClose = { code: 1006, reason: `HTTP ${answer.s}`, error: true };
        this.#ws.close();
        return;
      }
      this.#stage = 2;
      this.protocol = typeof answer.pr === 'string' ? answer.pr : '';
      this.readyState = OPEN;
      this.#emit(event('open'));
    } else {
      const { type, payload } = decodeFrame(await openChannel(this.#keys.s2c, ++this.#inCtr, AAD_WSS, bytes));
      if (type === FRAME_TEXT) this.#message(fromUtf8(payload));
      else if (type === FRAME_BINARY) this.#message(payload.slice().buffer);
      else if (type === FRAME_CLOSE) { this.#remoteClose = decodeClose(payload); this.readyState = CLOSING; }
      else throw new Error('unknown frame type');
    }
  }

  #message(data) {
    if (this.readyState !== OPEN) return;
    const init = { data, origin: '' };
    this.#emit(typeof MessageEvent === 'function' ? new MessageEvent('message', init) : event('message', init));
  }

  // A record that does not open, or anything else out of protocol: the connection cannot be trusted.
  #fail() {
    this.#remoteClose = { code: 1006, reason: '', error: true };
    try { this.#ws?.close(); } catch { /* already closed */ }
  }

  #closed(ws, ev) {
    if (ws !== this.#ws) return;
    if (this.#stage < 2 && !this.#remoteClose && this.readyState === CONNECTING) {
      if (ev.code === CLOSE_SESSION && this.#attempt++ < 1) {
        // The server no longer has the session: handshake again and connect once more.
        this.#host.forget(this.#session);
        this.#start();
        return;
      }
      if (ev.code === CLOSE_UNAUTHORIZED) this.#host.forget(this.#session);
      this.#finish(ev.code >= 4000 ? ev.code : 1006, ev.reason || '', false, true);
      return;
    }
    const remote = this.#remoteClose, local = this.#localClose;
    if (remote) this.#finish(remote.code, remote.reason, !remote.error, !!remote.error);
    else if (local && ev.code === 1000) this.#finish(local.code, local.reason, true, false);
    else this.#finish(ev.code >= 4000 ? ev.code : 1006, ev.reason || '', false, true);
  }

  #finish(code, reason, wasClean, failed) {
    if (this.readyState === CLOSED) return;
    clearTimeout(this.#closeTimer);
    this.readyState = CLOSED;
    if (failed) this.#emit(event('error'));
    const init = { code, reason, wasClean };
    this.#emit(typeof CloseEvent === 'function' ? new CloseEvent('close', init) : event('close', init));
  }

  /** Send a text (string) or binary (ArrayBuffer, typed array, Blob) message. */
  send(data) {
    if (this.readyState === CONNECTING) throw new Error('veilgate: the WebSocket is still connecting');
    if (this.readyState !== OPEN) return;
    const text = typeof data === 'string';
    this.#queue(text ? FRAME_TEXT : FRAME_BINARY, async () => {
      if (text) return utf8(data);
      if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      if (typeof data?.arrayBuffer === 'function') return new Uint8Array(await data.arrayBuffer());
      return new Uint8Array(data);
    });
  }

  // Records must leave in counter order, so sealing is serialised.
  #queue(type, payload) {
    const ws = this.#ws, keys = this.#keys;
    this.#outbound = this.#outbound.then(async () => {
      const bytes = await payload();
      if (ws !== this.#ws || ws.readyState !== 1) return;
      ws.send(await sealChannel(keys.c2s, ++this.#outCtr, AAD_WSC, encodeFrame(type, bytes, this.#host.pad)));
    }).catch(() => this.#fail());
  }

  /** Close the connection. The application sees `code` and `reason` (1000, or 3000-4999). */
  close(code = 1000, reason = '') {
    if (this.readyState >= CLOSING) return;
    if (code !== 1000 && !(code >= 3000 && code <= 4999)) throw new RangeError('close code must be 1000 or in 3000-4999');
    if (this.readyState === CONNECTING) {
      this.readyState = CLOSING;
      this.#localClose = { code, reason };
      if (this.#ws) this.#ws.close(); else this.#finish(1006, '', false, false);
      return;
    }
    this.readyState = CLOSING;
    this.#localClose = { code, reason };
    this.#queue(FRAME_CLOSE, async () => encodeClose(code, reason));
    // The server answers by closing the outer connection; do not wait for it forever.
    this.#closeTimer = setTimeout(() => { try { this.#ws.close(); } catch { /* already closed */ } }, 3000);
    this.#closeTimer.unref?.();
  }
}
