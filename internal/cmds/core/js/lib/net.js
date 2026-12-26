'use strict';
const EE = require('events');
const { Duplex } = require('stream');
const isIP = (s) => internal.isIP(String(s));
const badPort = (what, p) => internal.coded(new RangeError(what + ' should be >= 0 and < 65536. Received type ' + typeof p + ' (' + internal.inspect(p) + ').'), 'ERR_SOCKET_BAD_PORT');
class Socket extends Duplex {
  constructor(o) {
    super(o); this.allowHalfOpen = !!(o && o.allowHalfOpen); this._keepText = false; this.connecting = false; this.bytesRead = 0; this.bytesWritten = 0; this.fd = -1;
    if (o && typeof o.fd === 'number') this._open(o.fd);
  }
  _open(fd) { this.fd = fd; this.readable = this.writable = true; }
  get readyState() { return this.connecting ? 'opening' : this.fd >= 0 ? 'open' : 'closed'; }
  get pending() { return this.fd < 0; }
  connect(...a) {
    let cb = typeof a[a.length - 1] === 'function' ? a.pop() : null, o = a[0];
    if (!a.length || typeof o === 'object' && o && !o.path && o.port === undefined) throw internal.coded(new TypeError('The "options" or "port" or "path" argument must be specified'), 'ERR_MISSING_ARGS');
    if (typeof o !== 'object') o = typeof o === 'string' && isNaN(o) ? { path: o } : { port: o, host: a[1] };
    if (!o.path && !(Number(o.port) >= 0 && Number(o.port) < 65536)) throw badPort('Port', o.port);
    if (cb) this.once(this._secure ? 'secureConnect' : 'connect', cb);
    this.connecting = true;
    const host = o.host || o.hostname || 'localhost';
    if (o.timeout) this.setTimeout(o.timeout);
    setImmediate(() => {
      if (this.destroyed) return;
      internal.connect(o.path || null, host, Number(o.port), (err, fd, at) => {
        if (this.destroyed) { if (fd >= 0) internal.close(fd); return; }
        this.connecting = false;
        if (err) { this.destroy(err); return; }
        this._open(fd);
        this._remote = at;
        this.emit('connect'); this.emit('ready');
        if (this._secure) this.emit('secureConnect');
        this._reading = false; this._soon();
        if (this._held) { const h = this._held; this._held = null; h(); }
      });
    });
    return this;
  }
  get remoteAddress() { return this._remote ? this._remote.address : undefined; }
  get remotePort() { return this._remote ? this._remote.port : undefined; }
  get remoteFamily() { return this._remote ? this._remote.family : undefined; }
  get localAddress() { return this._remote ? this._remote.localAddress : undefined; }
  get localPort() { return this._remote ? this._remote.localPort : undefined; }
  address() { return this._remote ? { address: this.localAddress, port: this.localPort, family: this.remoteFamily } : {}; }
  _read() {
    if (this.fd < 0) return;
    internal.onRead(this.fd, (b, err) => {
      if (err) { this.destroy(err); return; }
      if (b === null) { internal.onRead(this.fd, null); this.push(null); if (!this.allowHalfOpen || this.writableEnded) this.end(); this._soon(); return; }
      this.bytesRead += b.length; this._touch();
      if (!this.push(b)) internal.onRead(this.fd, null);
    });
  }
  _write(b, e, cb) {
    if (this.fd < 0) { if (this.connecting) this._held = () => this._write(b, e, cb); else cb(internal.errno('EPIPE', 'write')); return; }
    this.bytesWritten += b.length; this._touch();
    internal.send(this.fd, b, cb);
  }
  _final(cb) { if (this.fd < 0 && this.connecting) { this._held = () => this._final(cb); return; } if (this.fd >= 0) internal.shutdown(this.fd); cb(); }
  _destroy(e, cb) { if (this.fd >= 0) internal.close(this.fd); this.fd = -1; clearTimeout(this._timer); this._failed = !!e; cb(e); }
  _maybeClose() { super._maybeClose(); if (this._closed) this._destroy(null, () => {}); }
  _maybeCloseW() { super._maybeCloseW(); if (this._closed) this._destroy(null, () => {}); }
  _touch() { if (this._limit) { clearTimeout(this._timer); this._timer = setTimeout(() => this.emit('timeout'), this._limit); } }
  setTimeout(ms, cb) { this._limit = ms; clearTimeout(this._timer); if (cb) this.once('timeout', cb); this._touch(); return this; }
  setNoDelay() { return this; } setKeepAlive() { return this; } ref() { return this; }
  unref() { if (this.fd >= 0) internal.unref(this.fd); return this; }
  end(...a) { super.end(...a); return this; }
}
class Server extends EE {
  constructor(o, f) { super(); if (typeof o === 'function') { f = o; o = {}; } this.listening = false; this._fd = -1; this._socks = new Set(); if (f) this.on('connection', f); }
  listen(...a) {
    const cb = typeof a[a.length - 1] === 'function' ? a.pop() : null;
    let o = a[0];
    if (o === undefined || o === null) o = { port: 0 }; else if (typeof o !== 'object') o = typeof o === 'string' && isNaN(o) ? { path: o } : { port: Number(o), host: typeof a[1] === 'string' ? a[1] : undefined };
    if (cb) this.once('listening', cb);
    if (!o.path && o.port !== undefined && o.port !== null && !(Number(o.port) >= 0 && Number(o.port) < 65536)) throw badPort('options.port', o.port);
    let r;
    try { r = internal.listen(o.path || null, o.host || '::', Number(o.port) || 0); } catch (e) { process.nextTick(() => this.emit('error', e)); return this; }
    this._fd = r.fd; this._at = r.address; this.listening = true;
    internal.onAccept(r.fd, (fd, at) => { const s = new Socket({ fd, allowHalfOpen: this._half }); s._remote = at; this._socks.add(s); s.on('close', () => { this._socks.delete(s); this._maybe(); }); this.emit('connection', s); s._soon(); });
    process.nextTick(() => this.emit('listening'));
    return this;
  }
  address() { return this._at === undefined ? null : this._at; }
  _maybe() { if (this._closing && this._socks.size === 0) { this._closing = false; process.nextTick(() => this.emit('close')); } }
  close(cb) { if (cb) this.once('close', cb); if (this._fd >= 0) internal.close(this._fd); this._fd = -1; this.listening = false; this._closing = true; this._maybe(); return this; }
  getConnections(cb) { cb(null, this._socks.size); }
  ref() { return this; } unref() { if (this._fd >= 0) internal.unref(this._fd); return this; }
}
const S = internal.callable(Socket), V = internal.callable(Server);
const connect = (...a) => new S(typeof a[0] === 'object' ? a[0] : {}).connect(...a);
module.exports = { Socket: S, Stream: S, Server: V, connect, createConnection: connect, createServer: (o, f) => new V(o, f), isIP, isIPv4: (s) => isIP(s) === 4, isIPv6: (s) => isIP(s) === 6 };
