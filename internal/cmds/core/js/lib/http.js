'use strict';
const EE = require('events');
const net = require('net');
const { Readable, Writable } = require('stream');
const STATUS_CODES = { 100: 'Continue', 101: 'Switching Protocols', 200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized', 402: 'Payment Required', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 406: 'Not Acceptable', 408: 'Request Timeout', 409: 'Conflict', 410: 'Gone', 411: 'Length Required', 413: 'Payload Too Large', 415: 'Unsupported Media Type', 418: "I'm a Teapot", 422: 'Unprocessable Entity', 426: 'Upgrade Required', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large', 500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout' };
const METHODS = ['ACL', 'BIND', 'CHECKOUT', 'CONNECT', 'COPY', 'DELETE', 'GET', 'HEAD', 'LINK', 'LOCK', 'M-SEARCH', 'MERGE', 'MKACTIVITY', 'MKCALENDAR', 'MKCOL', 'MOVE', 'NOTIFY', 'OPTIONS', 'PATCH', 'POST', 'PROPFIND', 'PROPPATCH', 'PURGE', 'PUT', 'QUERY', 'REBIND', 'REPORT', 'SEARCH', 'SOURCE', 'SUBSCRIBE', 'TRACE', 'UNBIND', 'UNLINK', 'UNLOCK', 'UNSUBSCRIBE'];
class IncomingMessage extends Readable {
  constructor(raw) {
    super();
    this.httpVersion = '1.1'; this.httpVersionMajor = 1; this.httpVersionMinor = 1; this.complete = false; this.rawHeaders = []; this.headers = {}; this.trailers = {}; this.aborted = false;
    for (const [k, v] of raw || []) {
      this.rawHeaders.push(k, v);
      const n = k.toLowerCase();
      if (n === 'set-cookie') (this.headers[n] ||= []).push(v); else if (n in this.headers) { if (!/^(content-length|content-type|host|user-agent|authorization|location|etag|age|server)$/.test(n)) this.headers[n] += (n === 'cookie' ? '; ' : ', ') + v; } else this.headers[n] = v;
    }
  }
  setTimeout() { return this; }
}
const heads = {
  setHeader(k, v) { if (this.headersSent) throw internal.coded(new Error('Cannot set headers after they are sent to the client'), 'ERR_HTTP_HEADERS_SENT'); this._h[k.toLowerCase()] = [k, v]; return this; },
  getHeader(k) { const x = this._h[k.toLowerCase()]; return x && x[1]; },
  getHeaders() { return Object.fromEntries(Object.entries(this._h).map(([k, x]) => [k, x[1]])); },
  getHeaderNames() { return Object.keys(this._h); },
  hasHeader(k) { return k.toLowerCase() in this._h; },
  removeHeader(k) { delete this._h[k.toLowerCase()]; },
  flushHeaders() {},
  _list() { const l = []; for (const [k, v] of Object.values(this._h)) for (const x of Array.isArray(v) ? v : [v]) l.push([k, String(x)]); return l; },
};
const mix = (c) => { for (const k of Object.keys(heads)) Object.defineProperty(c.prototype, k, { value: heads[k], configurable: true, writable: true }); };
class ClientRequest extends Writable {
  constructor(o, cb) {
    super();
    this._h = {}; this._o = o; this._body = []; this.method = (o.method || 'GET').toUpperCase(); this.path = o.path || '/'; this.protocol = o.protocol; this.host = o.hostname || o.host || 'localhost'; this.aborted = false; this.headersSent = false; this.reusedSocket = false; this.finished = false;
    if (/[\x00-\x20]/.test(this.path)) throw internal.coded(new TypeError('Request path contains unescaped characters'), 'ERR_UNESCAPED_CHARACTERS');
    const h = o.headers || {};
    for (const [k, v] of Array.isArray(h) ? h : h instanceof Headers ? h : Object.entries(h)) if (v !== undefined) this.setHeader(k, v);
    const port = o.port || (o.protocol === 'https:' ? 443 : 80);
    this._port = Number(port);
    if (!this.hasHeader('host')) this.setHeader('Host', (String(this.host).includes(':') ? '[' + this.host + ']' : this.host) + (this._port === (o.protocol === 'https:' ? 443 : 80) ? '' : ':' + port));
    if (o.auth && !this.hasHeader('authorization')) this.setHeader('Authorization', 'Basic ' + Buffer.from(o.auth).toString('base64'));
    if (cb) this.once('response', cb);
    if (o.timeout) this._limit = o.timeout;
    if (o.signal) o.signal.addEventListener('abort', () => this.destroy(Object.assign(new Error('The operation was aborted'), { name: 'AbortError', code: 'ABORT_ERR' })));
    this.socket = this.connection = new net.Socket();
    process.nextTick(() => this.emit('socket', this.socket));
  }
  _write(b, e, cb) { this._body.push(b); cb(); }
  _final(cb) {
    cb();
    const body = Buffer.concat(this._body);
    if (body.length && !this.hasHeader('content-length') && !this.hasHeader('transfer-encoding') || /^(POST|PUT|PATCH)$/.test(this.method) && !this.hasHeader('content-length') && !this.hasHeader('transfer-encoding')) this.setHeader('Content-Length', body.length);
    if (!this.hasHeader('connection')) this.setHeader('Connection', internal.major >= 19 ? 'keep-alive' : 'close');
    this.headersSent = this.finished = true;
    setImmediate(() => {
      if (this.destroyed) return;
      const o = this._o;
      internal.request({ secure: o.protocol === 'https:', host: String(this.host), port: this._port, socketPath: o.socketPath || '', method: this.method, path: this.path, headers: this._list(), body, limit: this._limit || 0, insecure: o.rejectUnauthorized === false || process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0' }, (err, r) => {
        if (this.destroyed) return;
        if (err) { if (err === 'timeout') { this.emit('timeout'); if (!this.destroyed && !this._timedOut) this.destroy(internal.errno('ETIMEDOUT', 'read')); return; } this.destroy(err); return; }
        const m = new IncomingMessage(r.headers);
        m.statusCode = r.status; m.statusMessage = r.text; m.socket = m.connection = this.socket; m.req = this; this.res = m;
        this.socket._remote = r.at;
        if (r.body.length) m.push(r.body);
        m.push(null); m.complete = true;
        m.on('end', () => this.emit('close'));
        if (!this.emit('response', m)) m.resume();
      });
    });
  }
  setTimeout(ms, cb) { this._limit = ms; if (cb) this.once('timeout', cb); return this; }
  abort() { if (!this.aborted) { this.aborted = true; this.emit('abort'); this.destroy(); } }
  _destroy(e, cb) { if (!e && !this.res) e = internal.errno('ECONNRESET', null, 'socket hang up'); cb(this.res ? null : e); }
  _maybeCloseW() {}
  setNoDelay() {} setSocketKeepAlive() {}
}
mix(ClientRequest);
const optionsOf = (u) => ({ protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port, path: u.pathname + u.search, auth: u.username ? decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password) : undefined });
const client = (protocol) => {
  const request = (u, o, cb) => {
    if (typeof u === 'string') u = optionsOf(new URL(u)); else if (u instanceof URL) u = optionsOf(u); else { cb = o; o = u; u = {}; }
    if (typeof o === 'function') { cb = o; o = {}; }
    o = { protocol, ...u, ...o };
    if (o.host && !o.hostname) o.hostname = o.host;
    if (o.protocol !== protocol) throw internal.coded(new TypeError('Protocol "' + o.protocol + '" not supported. Expected "' + protocol + '"'), 'ERR_INVALID_PROTOCOL');
    return new ClientRequest(o, cb);
  };
  return { request, get: (...a) => { const r = request(...a); r.end(); return r; } };
};
class ServerResponse extends Writable {
  constructor(req, sock) { super(); this._h = {}; this.statusCode = 200; this.statusMessage = undefined; this.headersSent = false; this.finished = false; this.socket = this.connection = sock; this.req = req; this.sendDate = true; }
  writeHead(code, msg, h) {
    if (typeof msg === 'object') { h = msg; msg = undefined; }
    this.statusCode = code; if (msg) this.statusMessage = msg;
    if (Array.isArray(h)) { for (let i = 0; i < h.length; i += 2) this.setHeader(h[i], h[i + 1]); } else for (const k of Object.keys(h || {})) this.setHeader(k, h[k]);
    this._ready = true;
    return this;
  }
  _head(len) {
    if (this.headersSent) return;
    if (!this.statusMessage) this.statusMessage = STATUS_CODES[this.statusCode] || 'unknown';
    const none = this.statusCode === 204 || this.statusCode === 304;
    if (this.sendDate && !this.hasHeader('date')) this.setHeader('Date', new Date().toUTCString());
    const keep = this.req.headers.connection !== 'close' && this.req.httpVersion !== '1.0';
    if (!this.hasHeader('connection')) this.setHeader('Connection', keep ? 'keep-alive' : 'close');
    if (keep) this.setHeader('Keep-Alive', 'timeout=5');
    if (!this.hasHeader('content-length') && !this.hasHeader('transfer-encoding') && !none) { if (len !== undefined) this.setHeader('Content-Length', len); else { this.setHeader('Transfer-Encoding', 'chunked'); this._chunked = true; } }
    this._keep = keep && String(this.getHeader('connection')).toLowerCase() !== 'close';
    this.headersSent = true;
    this.socket.write('HTTP/1.1 ' + this.statusCode + ' ' + this.statusMessage + '\r\n' + this._list().map(([k, v]) => k + ': ' + v + '\r\n').join('') + '\r\n');
  }
  _write(b, e, cb) {
    if (!this.headersSent && this.writableEnded && !this._writes.length) this._head(b.length); else this._head();
    if (this.req.method !== 'HEAD') { if (this._chunked) this.socket.write(b.length.toString(16) + '\r\n'); this.socket.write(b); if (this._chunked) this.socket.write('\r\n'); }
    cb();
  }
  _final(cb) { this._head(0); if (this._chunked && this.req.method !== 'HEAD') this.socket.write('0\r\n\r\n'); this.finished = true; if (this._keep) this.socket._nextRequest(); else this.socket.end(); cb(); }
  writeContinue() {} setTimeout() { return this; }
}
mix(ServerResponse);
class Server extends net.Server {
  constructor(o, f) {
    super(); if (typeof o === 'function') f = o;
    this._half = true;
    if (f) this.on('request', f);
    this.timeout = 0; this.keepAliveTimeout = 5000; this.headersTimeout = 60000; this.requestTimeout = 300000;
    this.on('connection', (s) => this._serve(s));
  }
  _serve(s) {
    let buf = Buffer.alloc(0), req = null, left = 0, chunked = false, busy = false;
    const step = () => {
      for (;;) {
        if (!req) {
          if (busy) return;
          const i = buf.indexOf('\r\n\r\n');
          if (i < 0) { if (buf.length > 16384) s.end('HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n'); return; }
          const [first, ...l] = buf.toString('latin1', 0, i).split('\r\n');
          buf = buf.subarray(i + 4);
          const m = /^([A-Z-]+) (\S+) HTTP\/(1\.[01])$/.exec(first);
          if (!m) { s.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); return; }
          req = new IncomingMessage(l.map((x) => { const j = x.indexOf(':'); return [x.slice(0, j), x.slice(j + 1).trim()]; }));
          req.method = m[1]; req.url = m[2]; req.httpVersion = m[3]; req.socket = req.connection = s;
          left = Number(req.headers['content-length']) || 0; chunked = /chunked/i.test(req.headers['transfer-encoding'] || '');
          busy = true;
          const res = new ServerResponse(req, s);
          if (!this.emit('request', req, res)) { res.statusCode = 404; res.end(); }
        }
        if (chunked) {
          const i = buf.indexOf('\r\n');
          if (i < 0) return;
          const n = parseInt(buf.toString('latin1', 0, i), 16);
          if (!(buf.length >= i + 4 + n)) return;
          if (n) req.push(Buffer.from(buf.subarray(i + 2, i + 2 + n)));
          buf = buf.subarray(i + 4 + n);
          if (n) continue;
        } else if (left > 0) {
          if (!buf.length) return;
          const b = buf.subarray(0, left); left -= b.length; buf = buf.subarray(b.length); req.push(Buffer.from(b));
          if (left > 0) return;
        }
        req.complete = true; req.push(null); req = null;
      }
    };
    s._nextRequest = () => { busy = false; if (s.readableEnded) s.end(); else process.nextTick(step); };
    s.on('data', (b) => { buf = Buffer.concat([buf, b]); step(); });
    s.on('end', () => { if (!busy) s.end(); });
    s.on('error', () => {});
  }
  setTimeout() { return this; } closeAllConnections() { for (const s of this._socks) s.destroy(); } closeIdleConnections() { this.closeAllConnections(); }
}
class Agent extends EE { constructor(o) { super(); this.options = { ...o }; this.maxSockets = o?.maxSockets || Infinity; this.keepAlive = !!o?.keepAlive; this.sockets = {}; this.requests = {}; } destroy() {} }

// What browsers have.
const bodyOf = (b, h) => {
  if (b === undefined || b === null) return null;
  const type = (t) => { if (!h.has('content-type')) h.set('content-type', t); };
  if (typeof b === 'string') { type('text/plain;charset=UTF-8'); return Buffer.from(b); }
  if (b instanceof URLSearchParams) { type('application/x-www-form-urlencoded;charset=UTF-8'); return Buffer.from(b.toString()); }
  if (b instanceof FormData) { const [t, x] = b._encode(); type(t); return x; }
  if (b instanceof Blob) { if (b.type) type(b.type); return b._b; }
  if (b instanceof ArrayBuffer) return Buffer.from(b);
  if (ArrayBuffer.isView(b)) return Buffer.from(b.buffer, b.byteOffset, b.byteLength);
  return typeof b === 'object' && b[Symbol.asyncIterator] ? b : Buffer.from(String(b));
};
class Headers {
  #m = new Map();
  constructor(h) { if (h) for (const [k, v] of h instanceof Headers || Array.isArray(h) || h instanceof Map ? h : Object.entries(h)) this.append(k, v); }
  append(k, v) { k = String(k).toLowerCase(); v = String(v).trim(); if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(k)) throw new TypeError('Headers.append: "' + k + '" is an invalid header name.'); const l = this.#m.get(k); if (l) l.push(v); else this.#m.set(k, [v]); }
  set(k, v) { this.#m.set(String(k).toLowerCase(), [String(v).trim()]); }
  get(k) { const l = this.#m.get(String(k).toLowerCase()); return l ? l.join(', ') : null; }
  has(k) { return this.#m.has(String(k).toLowerCase()); }
  delete(k) { this.#m.delete(String(k).toLowerCase()); }
  getSetCookie() { return (this.#m.get('set-cookie') || []).slice(); }
  forEach(f, t) { for (const [k, v] of this) f.call(t, v, k, this); }
  *entries() { for (const k of [...this.#m.keys()].sort()) yield [k, this.get(k)]; }
  *keys() { for (const [k] of this) yield k; }
  *values() { for (const [, v] of this) yield v; }
  [Symbol.iterator]() { return this.entries(); }
  [Symbol.for('nodejs.util.inspect.custom')](d, o) { return 'Headers ' + internal.inspect(Object.fromEntries(this.entries())); }
}
class Body {
  #b; #used = false;
  _set(b) { this.#b = b; }
  get _raw() { return this.#b; }
  get bodyUsed() { return this.#used; }
  get body() { const b = this.#b; return b === null || b === undefined ? null : this._stream ||= new ReadableStream({ start: (c) => { if (b.length) c.enqueue(new Uint8Array(b)); c.close(); } }); }
  async #take() { if (this.#used) throw new TypeError('Body is unusable: Body has already been read'); this.#used = this.#b !== null; let b = this.#b; if (b && !(b instanceof Uint8Array)) { const l = []; for await (const x of b) l.push(Buffer.from(x)); b = Buffer.concat(l); } return b || Buffer.alloc(0); }
  async text() { return (await this.#take()).toString().replace(/^\ufeff/, ''); }
  async json() { return JSON.parse(await this.text()); }
  async arrayBuffer() { const b = await this.#take(); return new Uint8Array(b).buffer; }
  async bytes() { return new Uint8Array(await this.#take()); }
  async blob() { return new Blob([await this.#take()], { type: this.headers.get('content-type') || '' }); }
  async formData() { const f = new FormData(); for (const [k, v] of new URLSearchParams(await this.text())) f.append(k, v); return f; }
}
class Request extends Body {
  constructor(u, o = {}) {
    super();
    const from = u instanceof Request ? u : null;
    if (!from) try { u = new URL(u); } catch (e) { throw new TypeError('Failed to parse URL from ' + u, { cause: e }); }
    this.url = from ? from.url : u.href;
    this.method = (o.method || (from ? from.method : 'GET')).toUpperCase();
    this.headers = new Headers(o.headers || (from ? from.headers : undefined));
    this.redirect = o.redirect || 'follow'; this.signal = o.signal || (from ? from.signal : null);
    if (o.body !== undefined && o.body !== null && (this.method === 'GET' || this.method === 'HEAD')) throw new TypeError('Request with GET/HEAD method cannot have body.');
    this._set(o.body !== undefined ? bodyOf(o.body, this.headers) : from ? from._raw : null);
  }
}
class Response extends Body {
  constructor(b, o = {}) { super(); this.status = o.status === undefined ? 200 : o.status; if (this.status !== 0 && !(this.status >= 200 && this.status <= 599)) throw new RangeError('init["status"] must be in the range of 200 to 599, inclusive.'); this.statusText = o.statusText || ''; this.headers = new Headers(o.headers); this.ok = this.status >= 200 && this.status < 300; this.redirected = false; this.type = 'default'; this.url = ''; this._set(bodyOf(b, this.headers)); }
  clone() { const r = new Response(null, this); r._set(this._raw); r.url = this.url; return r; }
  static json(v, o) { const r = new Response(JSON.stringify(v), o); r.headers.set('content-type', 'application/json'); return r; }
  static error() { const r = new Response(null, { status: 0 }); r.type = 'error'; return r; }
  [Symbol.for('nodejs.util.inspect.custom')](d) {
    const o = { status: this.status, statusText: this.statusText, headers: this.headers, body: this.body, bodyUsed: this.bodyUsed, ok: this.ok, redirected: this.redirected, type: this.type, url: this.url };
    return 'Response ' + internal.inspect(o, { depth: d });
  }
}
class Blob {
  constructor(l = [], o = {}) { if (l === null || typeof l !== 'object' && typeof l !== 'function' || !l[Symbol.iterator]) throw internal.invalid('"sources"', 'a sequence', l); this._b = Buffer.concat(Array.from(l, (x) => x instanceof Blob ? x._b : typeof x === 'string' ? Buffer.from(x) : Buffer.from(x.buffer || x, x.byteOffset, x.byteLength))); this.type = o.type || ''; Object.defineProperty(this, '_b', { enumerable: false }); }
  [Symbol.for('nodejs.util.inspect.custom')](d, o, inspect) { return 'Blob ' + inspect({ size: this.size, type: this.type }, o); }
  get size() { return this._b.length; }
  async text() { return this._b.toString(); }
  async arrayBuffer() { return new Uint8Array(this._b).buffer; }
  slice(a, b, type) { return new Blob([this._b.subarray(a, b)], { type }); }
}
class FormData {
  #l = [];
  append(k, v, name) { this.#l.push([String(k), v instanceof Blob ? v : String(v), name]); }
  set(k, v, name) { this.delete(k); this.append(k, v, name); }
  get(k) { const x = this.#l.find((x) => x[0] === k); return x ? x[1] : null; }
  getAll(k) { return this.#l.filter((x) => x[0] === k).map((x) => x[1]); }
  has(k) { return this.#l.some((x) => x[0] === k); }
  delete(k) { this.#l = this.#l.filter((x) => x[0] !== k); }
  *entries() { for (const [k, v] of this.#l) yield [k, v]; }
  [Symbol.iterator]() { return this.entries(); }
  _encode() {
    const mark = '----formdata-undici-0' + String(Math.floor(Math.random() * 1e11)).padStart(11, '0'), l = [];
    for (const [k, v, name] of this.#l) {
      let h = '--' + mark + '\r\nContent-Disposition: form-data; name="' + k + '"';
      if (v instanceof Blob) h += '; filename="' + (name || 'blob') + '"\r\nContent-Type: ' + (v.type || 'application/octet-stream');
      l.push(Buffer.from(h + '\r\n\r\n'), v instanceof Blob ? v._b : Buffer.from(v), Buffer.from('\r\n'));
    }
    l.push(Buffer.from('--' + mark + '--\r\n'));
    return ['multipart/form-data; boundary=' + mark, Buffer.concat(l)];
  }
}
// The ports that the standard for fetch does not let anybody ask.
const blocked = new Set('1 7 9 11 13 15 17 19 20 21 22 23 25 37 42 43 53 69 77 79 87 95 101 102 103 104 109 110 111 113 115 117 119 123 135 137 139 143 161 179 389 427 465 512 513 514 515 526 530 531 532 540 548 554 556 563 587 601 636 989 990 993 995 1719 1720 1723 2049 3659 4045 4190 5060 5061 6000 6566 6665 6666 6667 6668 6669 6679 6697 10080'.split(' '));
function fetch(input, init) {
  const all = new Promise((ok, bad) => {
    let q;
    try { q = new Request(input, init); } catch (e) { bad(e.code === 'ERR_INVALID_URL' ? Object.assign(new TypeError('Failed to parse URL from ' + input), { cause: e }) : e); return; }
    const sig = q.signal;
    if (sig && sig.aborted) { bad(sig.reason); return; }
    if (sig) sig.addEventListener('abort', () => bad(sig.reason));
    const at = new Error().stack.split('\n').slice(1);
    const failed = (cause, now) => { const e = new TypeError('fetch failed'); internal.asyncStack(e, 'fetch failed'); e.stack += internal.waiting(all); internal.emitted(e, undefined, 'node:internal/deps/undici/undici:' + (internal.major === 18 ? 11731 : 14900) + (internal.major === 18 ? '\n    Error.captureStackTrace(err, this);\n          ^' : '\n      Error.captureStackTrace(err);\n            ^')); if (now) e.stack = e.stack.split('\n').slice(0, 2).join('\n'); Object.defineProperty(e, 'cause', { value: cause, configurable: true, writable: true, enumerable: internal.major === 18 }); bad(e); };
    const go = (u, method, body, hops) => {
      if (u.protocol === 'data:') { const m = /^data:([^,]*?)(;base64)?,(.*)$/s.exec(u.href); const r = new Response(Buffer.from(decodeURIComponent(m[3]), m[2] ? 'base64' : 'utf8'), { headers: { 'content-type': m[1] || 'text/plain;charset=US-ASCII' } }); r.url = u.href; ok(r); return; }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') { failed(new Error('unknown scheme')); return; }
      if (blocked.has(u.port)) { const e = new Error('bad port'); e.stack = [e.stack.split('\n')[0], ...['makeNetworkError (node:internal/deps/undici/undici:9467:35)', 'mainFetch (node:internal/deps/undici/undici:10693:20)', 'fetching (node:internal/deps/undici/undici:10679:7)', 'fetch (node:internal/deps/undici/undici:10548:20)', 'fetch (node:internal/deps/undici/undici:14898:10)', 'fetch (node:internal/bootstrap/web/exposed-window-or-worker:75:12)'].map((s) => '    at ' + s), ...at].slice(0, 11).join('\n'); e.stack = internal.aged(e.stack); failed(e, true); return; }
      const h = new Headers(q.headers), l = [];
      h.delete('host');
      const def = (k, v) => { if (!h.has(k)) h.set(k, v); };
      def('accept', '*/*'); def('accept-language', '*'); def('sec-fetch-mode', 'cors'); def('user-agent', internal.major >= 20 ? 'node' : 'undici'); def('accept-encoding', 'gzip, deflate');
      if (u.username) def('authorization', 'Basic ' + Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64'));
      l.push(['host', u.host], ['connection', 'keep-alive']);
      for (const x of h) l.push(x);
      if (body) l.push(['content-length', String(body.length)]);
      const s = u.protocol === 'https:';
      internal.request({ secure: s, host: u.hostname.replace(/^\[|\]$/g, ''), port: Number(u.port) || (s ? 443 : 80), socketPath: '', method, path: u.pathname + u.search, headers: l, body: body || Buffer.alloc(0), limit: sig && sig._at ? Math.max(1, sig._at - Date.now()) : 0, connectLimit: 10000, insecure: process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0' }, (err, r) => {
        if (err) { if (err === 'timeout') err = Object.assign(new Error('Connect Timeout Error'), { name: 'ConnectTimeoutError', code: 'UND_ERR_CONNECT_TIMEOUT' }); failed(err); return; }
        const loc = r.headers.find(([k]) => k.toLowerCase() === 'location');
        if (r.status >= 301 && r.status <= 308 && r.status !== 304 && loc && q.redirect !== 'manual') {
          if (q.redirect === 'error') { failed(new Error('unexpected redirect')); return; }
          if (hops >= 20) { failed(new Error('redirect count exceeded')); return; }
          const get = r.status === 303 || r.status < 303 && method === 'POST';
          go(new URL(loc[1], u), get ? 'GET' : method, get ? null : body, hops + 1); return;
        }
        let b = r.body;
        const enc = (r.headers.find(([k]) => k.toLowerCase() === 'content-encoding') || [])[1];
        try { if (enc === 'gzip') b = require('zlib').gunzipSync(b); else if (enc === 'deflate') b = require('zlib').inflateSync(b); } catch (e) { failed(e); return; }
        const res = new Response(null, { status: r.status, statusText: r.text });
        for (const [k, v] of r.headers) res.headers.append(k, v);
        res._set(r.status === 204 || method === 'HEAD' ? null : b); res.type = 'basic'; res.url = u.href; res.redirected = hops > 0;
        ok(res);
      });
    };
    const start = (b) => setImmediate(() => go(new URL(q.url), q.method, b, 0));
    if (q._raw && !(q._raw instanceof Uint8Array)) (async () => { const l = []; for await (const x of q._raw) l.push(Buffer.from(x)); start(Buffer.concat(l)); })().catch(bad); else start(q._raw);
  });
  return all;
}
const Srv = internal.callable(Server);
module.exports = { METHODS, STATUS_CODES, Agent, ClientRequest, IncomingMessage, ServerResponse, OutgoingMessage: ClientRequest, Server: Srv, createServer: (o, f) => new Srv(o, f), ...client('http:'), globalAgent: new Agent(), maxHeaderSize: 16384 };
for (const [k, v] of Object.entries({ fetch, Headers, Request, Response, FormData, Blob, client, WebSocket: class WebSocket extends require('events').EventTarget { constructor(u) { super(); this.url = String(u); this.readyState = 0; const x = new URL(String(u)); net.connect({ host: x.hostname, port: x.port || (x.protocol === 'wss:' ? 443 : 80) }).on('error', () => { this.readyState = 3; this.dispatchEvent(new Event('error')); this.dispatchEvent(new Event('close')); }).on('connect', function () { this.destroy(new Error('closed')); }); } close() { this.readyState = 3; } send() {} } })) Object.defineProperty(module.exports, k, { value: v, configurable: true });
