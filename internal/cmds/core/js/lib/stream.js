'use strict';
const EE = require('events');
const { StringDecoder } = require('string_decoder');
class Stream extends EE {
  pipe(to, o) {
    this.on('data', (b) => { if (to.write(b) === false && this.pause) { this.pause(); to.once('drain', () => this.resume()); } });
    if (!o || o.end !== false) if (to !== process.stdout && to !== process.stderr) this.on('end', () => to.end());
    if (to.emit) to.emit('pipe', this);
    return to;
  }
}
const readable = {
  _initRead(o) {
    this.readable = true; this.readableEnded = false; this.readableFlowing = null; this._buf = []; this._ended = false; this._reading = false;
    this.readableObjectMode = !!(o && (o.objectMode || o.readableObjectMode)); this.destroyed = false; this._dec = null;
    if (o && o.read) this._read = o.read;
    if (o && o.destroy) this._destroy = o.destroy;
    if (o && o.encoding) this.setEncoding(o.encoding);
  },
  _read() {},
  setEncoding(e) { this._dec = new StringDecoder(e); this.readableEncoding = this._dec.encoding; return this; },
  push(b, e) {
    this._reading = false;
    if (b === null) { this._ended = true; if (this._dec) { const s = this._dec.end(); if (s) this._buf.push(s); } this._soon(); return false; }
    if (!this.readableObjectMode) {
      if (typeof b === 'string') b = Buffer.from(b, e);
      if (!(b instanceof Uint8Array)) throw internal.invalid('"chunk"', 'of type string or an instance of Buffer, TypedArray, or DataView', b);
      if (this._dec) b = this._dec.write(b);
      if (b.length === 0) { this._soon(); return true; }
    }
    this._buf.push(b);
    this._soon();
    return this._buf.length < 16;
  },
  unshift(b) { this._buf.unshift(b); this._soon(); },
  _soon() { if (!this._due) { this._due = true; process.nextTick(() => { this._due = false; this._flow(); }); } },
  _flow() {
    if (this.destroyed) return;
    if (this.readableFlowing) {
      while (this._buf.length && this.readableFlowing) internal.within('addChunk (node:internal/streams/readable:561:12);readableAddChunkPushByteMode (node:internal/streams/readable:512:3);Readable.push (node:internal/streams/readable:392:5)', 'addChunk (node:internal/streams/readable:368:12);readableAddChunk (node:internal/streams/readable:341:9);Readable.push (node:internal/streams/readable:278:10)', this.emit, this, ['data', this._buf.shift()]);
    } else if (this.listenerCount('readable') && (this._buf.length || this._ended) && !this.readableEnded) this.emit('readable');
    if (this._ended && !this._buf.length) {
      if (!this.readableEnded && (this.readableFlowing || this.listenerCount('readable'))) { this.readableEnded = true; this.readable = false; internal.within('endReadableNT (node:internal/streams/readable:1698:12);process.processTicksAndRejections (node:internal/process/task_queues:90:21)', 'endReadableNT (node:internal/streams/readable:1400:12);process.processTicksAndRejections (node:internal/process/task_queues:82:21)', this.emit, this, ['end']); this._maybeClose(); }
      return;
    }
    if (!this._ended && !this._reading && this._buf.length < 16 && this.readableFlowing !== false && (this.readableFlowing || this.listenerCount('readable'))) {
      this._reading = true;
      try { this._read(65536); } catch (e) { this.destroy(e); }
    }
  },
  _maybeClose() { if ((!this._writes || this.writableFinished) && !this._closed) { this._closed = true; process.nextTick(() => this._failed === undefined ? this.emit('close') : this.emit('close', this._failed)); } },
  read(n) {
    if (!this._buf.length) { this._soon(); return null; }
    if (this.readableObjectMode) return this._buf.shift();
    const all = typeof this._buf[0] === 'string' ? this._buf.join('') : Buffer.concat(this._buf);
    if (n === undefined || n >= all.length) { this._buf = []; this._soon(); if (n > all.length && !this._ended) { this._buf = [all]; return null; } return all; }
    this._buf = [all.slice(n)];
    return all.slice(0, n);
  },
  resume() { this.readableFlowing = true; this._soon(); return this; },
  pause() { this.readableFlowing = false; return this; },
  isPaused() { return this.readableFlowing === false; },
  _listens(type) { if (type === 'data' && this.readableFlowing !== false) this.resume(); else if (type === 'readable') this._soon(); },
  async *[Symbol.asyncIterator]() {
    let wake = null, err = null;
    const go = () => { if (wake) { wake(); wake = null; } };
    this.on('readable', go); this.on('end', go); this.on('error', (e) => { err = e; go(); }); this.on('close', go);
    for (;;) {
      if (err) throw err;
      const b = this.read();
      if (b !== null) { yield b; continue; }
      if (this.readableEnded || this.destroyed) return;
      await new Promise((ok) => { wake = ok; });
    }
  },
  async toArray() { const l = []; for await (const x of this) l.push(x); return l; },
};
const writable = {
  _initWrite(o) {
    this.writable = true; this.writableEnded = false; this.writableFinished = false; this._writes = []; this._writing = false; this.destroyed = false; this.writableNeedDrain = false;
    this.writableObjectMode = !!(o && (o.objectMode || o.writableObjectMode)); this._cork = 0;
    if (o && o.write) this._write = o.write;
    if (o && o.final) this._final = o.final;
    if (o && o.destroy) this._destroy = o.destroy;
  },
  _write(b, e, cb) { cb(); },
  write(b, e, cb) {
    if (typeof e === 'function') { cb = e; e = undefined; }
    if (this.writableEnded) { const x = internal.coded(new Error('write after end'), 'ERR_STREAM_WRITE_AFTER_END'); process.nextTick(() => { if (cb) cb(x); this.emit('error', x); }); return false; }
    if (!this.writableObjectMode) {
      if (typeof b === 'string') { if (!this._keepText) b = Buffer.from(b, e); } else if (!(b instanceof Uint8Array)) throw internal.invalid('"chunk"', 'of type string or an instance of Buffer, TypedArray, or DataView', b);
    }
    this._writes.push([b, e || 'buffer', cb]);
    this._pump();
    this.writableNeedDrain = this._writes.length > 16;
    return !this.writableNeedDrain;
  },
  cork() {}, uncork() {}, setDefaultEncoding() { return this; },
  _pump() {
    if (this._writing || this.destroyed) return;
    if (!this._writes.length) {
      if (this.writableNeedDrain) { this.writableNeedDrain = false; process.nextTick(() => this.emit('drain')); }
      if (this.writableEnded && !this._finishing) {
        this._finishing = true;
        const done = (err) => { if (err) { this.destroy(err); return; } process.nextTick(() => { this.writableFinished = true; this.emit('finish'); if (this._endCb) this._endCb(); if (!this._buf || this.readableEnded) this._maybeCloseW(); }); };
        if (this._final) this._final(done); else done();
      }
      return;
    }
    this._writing = true;
    const [b, e, cb] = this._writes.shift();
    let sync = true;
    this._write(b, e, (err) => {
      this._writing = false;
      if (err) { if (cb) cb(err); this.destroy(err); return; }
      if (cb) process.nextTick(cb, null);
      if (sync) process.nextTick(() => this._pump()); else this._pump();
    });
    sync = false;
  },
  _maybeCloseW() { if (!this._closed) { this._closed = true; process.nextTick(() => this.emit('close')); } },
  end(b, e, cb) {
    if (typeof b === 'function') { cb = b; b = undefined; } else if (typeof e === 'function') { cb = e; e = undefined; }
    if (b !== undefined && b !== null) this.write(b, e);
    if (cb) this._endCb = cb;
    this.writableEnded = true; this.writable = false;
    this._pump();
    return this;
  },
};
const common = {
  _destroy(err, cb) { cb(err); },
  destroy(err) {
    if (this.destroyed) return this;
    this.destroyed = true; this.readable = false; this.writable = false;
    this._destroy(err || null, (e) => process.nextTick(() => { if (e) this.emit('error', e); if (!this._closed) { this._closed = true; if (this._failed === undefined) this.emit('close'); else this.emit('close', this._failed); } }));
    return this;
  },
};
const mix = (c, ...l) => { for (const o of l) for (const k of Reflect.ownKeys(o)) Object.defineProperty(c.prototype, k, { value: o[k], writable: true, configurable: true }); };
const listens = (c) => { for (const n of ['on', 'addListener']) { const f = EE.prototype[n]; Object.defineProperty(c.prototype, n, { writable: true, configurable: true, value(type, g) { f.call(this, type, g); this._listens(type); return this; } }); } };
class ReadableC extends Stream { constructor(o) { super(); this._initRead(o); } }
class WritableC extends Stream { constructor(o) { super(); this._initWrite(o); } }
class DuplexC extends Stream { constructor(o) { super(); this._initRead(o); this._initWrite(o); this.allowHalfOpen = !o || o.allowHalfOpen !== false; } }
mix(ReadableC, readable, common); mix(WritableC, writable, common); mix(DuplexC, readable, writable, common);
listens(ReadableC); listens(DuplexC);
const Readable = internal.callable(ReadableC, function (o) { EE.call(this); this._initRead(o); });
const Writable = internal.callable(WritableC, function (o) { EE.call(this); this._initWrite(o); });
const Duplex = internal.callable(DuplexC, function (o) { EE.call(this); this._initRead(o); this._initWrite(o); });
class TransformC extends Duplex {
  constructor(o) { super(o); this._initTransform(o); }
  _initTransform(o) { if (o && o.transform) this._transform = o.transform; if (o && o.flush) this._flush = o.flush; }
  _transform(b, e, cb) { cb(null, b); }
  _write(b, e, cb) { this._transform(b, e, (err, x) => { if (!err && x !== undefined && x !== null) this.push(x); cb(err); }); }
  _final(cb) { if (this._flush) this._flush((err, x) => { if (x !== undefined && x !== null) this.push(x); this.push(null); cb(err); }); else { this.push(null); cb(); } }
}
const Transform = internal.callable(TransformC, function (o) { Duplex.call(this, o); this._initTransform(o); });
class PassThrough extends Transform {}
Readable.from = (it, o) => {
  if (typeof it === 'string' || it instanceof Uint8Array) it = [it];
  const g = it[Symbol.asyncIterator] ? it[Symbol.asyncIterator]() : it[Symbol.iterator]();
  return new Readable({ objectMode: true, ...o, read() { Promise.resolve(g.next()).then((r) => Promise.resolve(r.value).then((v) => this.push(r.done ? null : v)), (e) => this.destroy(e)); } });
};
Readable.fromWeb = (s) => Readable.from(s);
Readable.toWeb = (s) => new ReadableStream({ start(c) { s.on('data', (b) => c.enqueue(b)); s.on('end', () => c.close()); } });
function finished(s, o, cb) {
  if (typeof o === 'function') cb = o;
  let done = false;
  const f = (e) => { if (!done) { done = true; cb(e); } };
  s.on('error', f); s.on('end', () => { if (!s._writes || s.writableFinished || s.writableEnded === false) f(); }); s.on('finish', () => { if (!s._buf || s.readableEnded) f(); }); s.on('close', () => f());
  return () => { done = true; };
}
function pipeline(...l) {
  const cb = typeof l[l.length - 1] === 'function' && l.length > 1 && !l[l.length - 1].prototype?.next ? l.pop() : () => {};
  if (Array.isArray(l[0])) l = l[0];
  const own = new Set();
  let last; // what the last one promises, if it is a function that gives nothing to read
  l = l.reduce((all, s, i) => { if (typeof s === 'function') { s = s(all[all.length - 1]); if (i === l.length - 1 && typeof s?.then === 'function') { last = s; return all; } s = Readable.from(s); own.add(s); } all.push(s); return all; }, []).map((s) => typeof s.pipe !== 'function' && typeof s.write !== 'function' ? Readable.from(s) : s);
  let done = false;
  const end = (e) => { if (!done) { done = true; if (e) for (const s of l) s.destroy?.(); cb(e); } };
  l.forEach((s, i) => { s.on('error', end); if (i && !own.has(s)) l[i - 1].pipe(s); });
  const to = l[l.length - 1];
  if (last) last.then(() => end(), end); else { to.on('finish', () => end()); if (!to._writes) to.on('end', () => end()); }
  return to;
}
class ReadableStream {
  #l = []; #wait = []; #end = false; #err; #o;
  constructor(o = {}) {
    this.#o = o; this.locked = false;
    const c = { enqueue: (v) => { if (this.#wait.length) this.#wait.shift()[0]({ value: v, done: false }); else this.#l.push(v); }, close: () => { this.#end = true; for (const w of this.#wait) w[0]({ value: undefined, done: true }); this.#wait = []; }, error: (e) => { this.#err = e; for (const w of this.#wait) w[1](e); }, desiredSize: 1 };
    this._c = c;
    if (o.start) o.start(c);
  }
  _next() {
    if (this.#l.length) return Promise.resolve({ value: this.#l.shift(), done: false });
    if (this.#err) return Promise.reject(this.#err);
    if (this.#end) return Promise.resolve({ value: undefined, done: true });
    const p = new Promise((ok, bad) => this.#wait.push([ok, bad]));
    if (this.#o.pull) this.#o.pull(this._c);
    return p;
  }
  getReader() { this.locked = true; return { read: () => this._next(), releaseLock: () => { this.locked = false; }, cancel: () => this.cancel(), closed: Promise.resolve() }; }
  cancel() { this.#end = true; this.#l = []; return Promise.resolve(); }
  async *[Symbol.asyncIterator]() { for (;;) { const r = await this._next(); if (r.done) return; yield r.value; } }
}
const wait = (f) => (...a) => new Promise((ok, bad) => f(...a, (e) => e ? bad(e) : ok()));
Stream.prototype.constructor = Stream;
module.exports = Object.assign(internal.callable(Stream, function () { EE.call(this); }), { Stream: undefined, Readable, Writable, Duplex, Transform, PassThrough, finished, pipeline, ReadableStream, promises: { finished: wait(finished), pipeline: wait(pipeline) } });
module.exports.Stream = module.exports;
