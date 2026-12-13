// install(): the page's own fetch and XMLHttpRequest, replaced by versions that send the calls the
// tunnel covers through it. Code that uses fetch, axios or any XHR-based library runs unchanged.
// Requests to other origins, and paths outside `only`, go to the original implementations.

const XHR_EVENTS = ['readystatechange', 'loadstart', 'progress', 'abort', 'error', 'load', 'timeout', 'loadend'];
const UPLOAD_EVENTS = ['loadstart', 'progress', 'abort', 'error', 'load', 'timeout', 'loadend'];

const Progress = globalThis.ProgressEvent ?? class ProgressEvent extends Event {
  constructor(type, init = {}) {
    super(type);
    this.lengthComputable = !!init.lengthComputable;
    this.loaded = init.loaded ?? 0;
    this.total = init.total ?? 0;
  }
};

/** An EventTarget with `on<event>` handler properties, as XMLHttpRequest and its upload object have. */
class HandlerTarget extends EventTarget {
  /** Whether anything listens: an upload nobody watches is not asked for progress. */
  used = false;
  constructor(names) {
    super();
    for (const name of names) {
      let handler = null;
      const listener = (ev) => handler?.call(this, ev);
      Object.defineProperty(this, `on${name}`, {
        configurable: true, enumerable: true,
        get: () => handler,
        set: (fn) => {
          if (!handler && typeof fn === 'function') super.addEventListener(name, listener);
          handler = typeof fn === 'function' ? fn : null;
          if (handler) this.used = true;
        },
      });
    }
  }
  addEventListener(...args) { this.used = true; return super.addEventListener(...args); }
}

const copyEvent = (ev) => ('loaded' in ev
  ? new Progress(ev.type, { lengthComputable: ev.lengthComputable, loaded: ev.loaded, total: ev.total })
  : new Event(ev.type));

function makeXhr(tunnel, Native) {
  class TunnelXMLHttpRequest extends HandlerTarget {
    #native = null;        // the original XMLHttpRequest, when this request does not go through the tunnel
    #tunnelled = false;
    #state = 0;
    #method = 'GET';
    #path = '';
    #url = '';
    #headers = {};
    #status = 0;
    #responseHeaders = {};
    #bytes = null;
    #responseType = '';
    #timeout = 0;
    #withCredentials = false;
    #mime = null;
    #controller = null;
    #cache;
    upload = new HandlerTarget(UPLOAD_EVENTS);

    constructor() { super(XHR_EVENTS); }

    open(method, url, async = true, ...credentials) {
      const path = async === false ? null : tunnel.pathOf(String(url));   // a synchronous request cannot wait for the tunnel
      this.#controller?.abort();
      if (path !== null && tunnel.tunnels(path)) {
        this.#native = null;
        this.#tunnelled = true;
        this.#method = String(method).toUpperCase();
        this.#path = path;
        try { this.#url = new URL(String(url), globalThis.location?.href).href; } catch { this.#url = String(url); }
        this.#headers = {};
        this.#status = 0; this.#responseHeaders = {}; this.#bytes = null; this.#cache = undefined;
        this.#setState(1);
        return;
      }
      this.#tunnelled = false;
      const native = this.#native = new Native();
      for (const name of XHR_EVENTS) native.addEventListener(name, (ev) => this.dispatchEvent(copyEvent(ev)));
      native.open(method, url, async, ...credentials);
      if (async !== false) {
        if (this.#responseType) native.responseType = this.#responseType;
        if (this.#timeout) native.timeout = this.#timeout;
      }
      if (this.#withCredentials) native.withCredentials = true;
      if (this.#mime) native.overrideMimeType(this.#mime);
    }

    setRequestHeader(name, value) {
      if (this.#native) return this.#native.setRequestHeader(name, value);
      if (this.#state !== 1) throw new DOMException('The object is in an invalid state.', 'InvalidStateError');
      const key = Object.keys(this.#headers).find((k) => k.toLowerCase() === String(name).toLowerCase());
      if (key) this.#headers[key] += `, ${value}`; else this.#headers[name] = String(value);
    }

    send(body = null) {
      if (this.#native) {
        if (this.upload.used) {
          for (const name of UPLOAD_EVENTS) this.#native.upload.addEventListener(name, (ev) => this.upload.dispatchEvent(copyEvent(ev)));
        }
        return this.#native.send(body);
      }
      if (!this.#tunnelled || this.#state !== 1) throw new DOMException('The object is in an invalid state.', 'InvalidStateError');
      this.#run(body);
    }

    async #run(body) {
      const controller = this.#controller = new AbortController();
      let timedOut = false;
      const timer = this.#timeout ? setTimeout(() => { timedOut = true; controller.abort(); }, this.#timeout) : null;
      const watched = this.upload.used && body != null;
      const emit = (target, type, loaded = 0, total = 0) => target.dispatchEvent(new Progress(type, { lengthComputable: total > 0, loaded, total }));
      emit(this, 'loadstart');
      if (watched) emit(this.upload, 'loadstart');
      try {
        if (body != null && typeof body === 'object' && typeof body.documentElement === 'object') body = new XMLSerializer().serializeToString(body);
        let sent = 0, size = 0;
        const res = await tunnel.request(this.#method, this.#path, {
          headers: this.#headers,
          body: body ?? undefined,
          signal: controller.signal,
          onUpload: watched ? (loaded, total) => { sent = loaded; size = total; emit(this.upload, 'progress', loaded, total); } : undefined,
          onDownload: (loaded, total) => { if (this.#state === 1) emit(this, 'progress', loaded, total); },
        });
        if (controller.signal.aborted) return;
        if (watched) {
          if (sent < size || !size) emit(this.upload, 'progress', size, size);
          emit(this.upload, 'load', size, size);
          emit(this.upload, 'loadend', size, size);
        }
        this.#status = res.status;
        this.#responseHeaders = res.headers;
        this.#bytes = res.bytes ?? new Uint8Array(0);
        this.#setState(2);
        this.#setState(3);
        const length = this.#bytes.length;
        emit(this, 'progress', length, length);
        this.#setState(4);
        emit(this, 'load', length, length);
        emit(this, 'loadend', length, length);
      } catch {
        if (controller.signal.aborted && !timedOut) return;      // abort() has reported it
        this.#status = 0; this.#bytes = null; this.#cache = undefined;
        this.#setState(4);
        const type = timedOut ? 'timeout' : 'error';
        if (watched) { emit(this.upload, type); emit(this.upload, 'loadend'); }
        emit(this, type);
        emit(this, 'loadend');
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    abort() {
      if (this.#native) return this.#native.abort();
      const running = this.#controller && !this.#controller.signal.aborted && this.#state > 0 && this.#state < 4;
      this.#controller?.abort();
      this.#status = 0; this.#bytes = null; this.#cache = undefined;
      if (running) {
        this.#setState(4);
        this.dispatchEvent(new Progress('abort'));
        this.dispatchEvent(new Progress('loadend'));
      }
      this.#state = 0;
    }

    #setState(state) {
      this.#state = state;
      this.dispatchEvent(new Event('readystatechange'));
    }

    getResponseHeader(name) {
      if (this.#native) return this.#native.getResponseHeader(name);
      const value = this.#responseHeaders[String(name).toLowerCase()];
      return value === undefined || this.#state < 2 ? null : Array.isArray(value) ? value.join(', ') : String(value);
    }
    getAllResponseHeaders() {
      if (this.#native) return this.#native.getAllResponseHeaders();
      if (this.#state < 2) return '';
      return Object.keys(this.#responseHeaders).map((name) => `${name}: ${this.getResponseHeader(name)}\r\n`).join('');
    }
    overrideMimeType(mime) { this.#mime = mime; this.#native?.overrideMimeType(mime); }

    get readyState() { return this.#native ? this.#native.readyState : this.#state; }
    get status() { return this.#native ? this.#native.status : this.#status; }
    get statusText() { return this.#native ? this.#native.statusText : ''; }
    get responseURL() { return this.#native ? this.#native.responseURL : this.#state >= 2 ? this.#url : ''; }
    get responseType() { return this.#responseType; }
    set responseType(type) { this.#responseType = type; if (this.#native) this.#native.responseType = type; }
    get timeout() { return this.#timeout; }
    set timeout(ms) { this.#timeout = Number(ms) || 0; if (this.#native) this.#native.timeout = this.#timeout; }
    get withCredentials() { return this.#withCredentials; }
    set withCredentials(on) { this.#withCredentials = !!on; if (this.#native) this.#native.withCredentials = !!on; }

    get responseText() {
      if (this.#native) return this.#native.responseText;
      if (this.#responseType !== '' && this.#responseType !== 'text') throw new DOMException('responseText is only available for text responses.', 'InvalidStateError');
      return this.#state < 3 || !this.#bytes ? '' : new TextDecoder().decode(this.#bytes);
    }
    get responseXML() {
      if (this.#native) return this.#native.responseXML;
      return this.#responseType === 'document' ? this.response : null;
    }
    get response() {
      if (this.#native) return this.#native.response;
      const type = this.#responseType;
      if (type === '' || type === 'text') return this.responseText;
      if (this.#state !== 4 || !this.#bytes) return null;
      if (this.#cache !== undefined) return this.#cache;
      const bytes = this.#bytes;
      const mime = this.#mime ?? this.getResponseHeader('content-type') ?? '';
      let value = null;
      try {
        if (type === 'json') value = JSON.parse(new TextDecoder().decode(bytes));
        else if (type === 'arraybuffer') value = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        else if (type === 'blob') value = new Blob([bytes], { type: mime });
        else if (type === 'document') value = new DOMParser().parseFromString(new TextDecoder().decode(bytes), mime.includes('html') ? 'text/html' : 'application/xml');
      } catch { value = null; }
      return (this.#cache = value);
    }
  }
  for (const [name, value] of Object.entries({ UNSENT: 0, OPENED: 1, HEADERS_RECEIVED: 2, LOADING: 3, DONE: 4 })) {
    Object.defineProperty(TunnelXMLHttpRequest, name, { value, enumerable: true });
    Object.defineProperty(TunnelXMLHttpRequest.prototype, name, { value, enumerable: true });
  }
  return TunnelXMLHttpRequest;
}

/**
 * Replace `fetch` and `XMLHttpRequest` on `target` (the global object by default). Returns a
 * function that puts the originals back.
 */
export function install(tunnel, target = globalThis) {
  const nativeFetch = target.fetch;
  const NativeXhr = target.XMLHttpRequest;
  if (typeof nativeFetch === 'function') {
    // The tunnel's own requests must keep using the original.
    if (tunnel.defaultTransport) tunnel.transport = (...args) => nativeFetch.apply(target, args);
    target.fetch = function fetch(input, init) {
      const url = typeof Request !== 'undefined' && input instanceof Request ? input.url : String(input);
      const path = tunnel.pathOf(url);
      if (path === null || !tunnel.tunnels(path)) return nativeFetch.call(target, input, init);
      return tunnel.fetch(input, init);
    };
  }
  if (typeof NativeXhr === 'function') {
    tunnel.NativeXhr = NativeXhr;
    target.XMLHttpRequest = makeXhr(tunnel, NativeXhr);
  }
  return () => {
    if (typeof nativeFetch === 'function') target.fetch = nativeFetch;
    if (typeof NativeXhr === 'function') target.XMLHttpRequest = NativeXhr;
  };
}
