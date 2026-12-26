'use strict';
const invalid = (name, want, v) => internal.invalid(name, want, v);
const shape = Symbol('shapeMode'), capture = Symbol('kCapture'), young = internal.major !== 18;
const init = (e) => { if (e._events === undefined || e._events === Object.getPrototypeOf(e)._events) { e._events = Object.create(null); e._eventsCount = 0; } e._maxListeners = e._maxListeners || undefined; if (young) e[shape] = false; e[capture] = false; };
class EventEmitter {
  constructor() { init(this); }
  setMaxListeners(n) { if (typeof n !== 'number' || !(n >= 0)) throw typeof n === 'number' ? internal.coded(new RangeError('The value of "setMaxListeners" is out of range. It must be >= 0. Received ' + n), 'ERR_OUT_OF_RANGE') : invalid('"setMaxListeners"', 'of type number', n); this._maxListeners = n; return this; }
  getMaxListeners() { return this._maxListeners === undefined ? EventEmitter.defaultMaxListeners : this._maxListeners; }
  emit(type, ...args) {
    const l = this._events && this._events[type];
    if (type === 'error' && (l === undefined || l.length === 0)) {
      const e = args[0];
      if (e instanceof Error) throw internal.emitted(e, this.constructor.name);
      const err = new Error('Unhandled error. (' + (typeof e === 'string' ? "'" + e + "'" : internal.inspect(e)) + ')');
      internal.coded(err, 'ERR_UNHANDLED_ERROR'); err.context = e;
      throw internal.emitted(err);
    }
    if (l === undefined || l.length === 0) return false;
    for (const f of l.slice()) f.apply(this, args);
    return true;
  }
  _add(type, f, front) {
    if (typeof f !== 'function') throw invalid('"listener"', 'of type function', f);
    if (typeof type === 'string' && type.startsWith('SIG') && this === globalThis.process) internal.catches(type);
    if (this._events === undefined) { this._events = Object.create(null); this._eventsCount = 0; }
    if (this._events.newListener) this.emit('newListener', type, f.listener || f);
    const l = this._events[type];
    if (l === undefined) { this._events[type] = [f]; this._eventsCount++; } else if (front) l.unshift(f); else l.push(f);
    return this;
  }
  on(type, f) { return this._add(type, f, false); }
  addListener(type, f) { return this._add(type, f, false); }
  prependListener(type, f) { return this._add(type, f, true); }
  _once(type, f) {
    if (typeof f !== 'function') throw invalid('"listener"', 'of type function', f);
    const g = (...a) => { this.removeListener(type, g); return f.apply(this, a); };
    g.listener = f;
    return g;
  }
  once(type, f) { return this.on(type, this._once(type, f)); }
  prependOnceListener(type, f) { return this.prependListener(type, this._once(type, f)); }
  removeListener(type, f) {
    if (typeof f !== 'function') throw invalid('"listener"', 'of type function', f);
    const l = this._events && this._events[type];
    if (!l) return this;
    for (let i = l.length - 1; i >= 0; i--) {
      if (l[i] === f || l[i].listener === f) {
        l.splice(i, 1);
        if (l.length === 0) { delete this._events[type]; this._eventsCount--; }
        if (this._events.removeListener) this.emit('removeListener', type, f);
        break;
      }
    }
    return this;
  }
  off(type, f) { return this.removeListener(type, f); }
  removeAllListeners(type) {
    if (type === undefined) { this._events = Object.create(null); this._eventsCount = 0; } else if (this._events && this._events[type]) { delete this._events[type]; this._eventsCount--; }
    return this;
  }
  listeners(type) { return (this._events && this._events[type] || []).map((f) => f.listener || f); }
  rawListeners(type) { return (this._events && this._events[type] || []).slice(); }
  listenerCount(type) { return (this._events && this._events[type] || []).length; }
  eventNames() { return this._events ? Reflect.ownKeys(this._events) : []; }
}
EventEmitter.defaultMaxListeners = 10;
// Before there were classes people called it as a function: EventEmitter.call(this).
const Emitter = internal.callable(EventEmitter, function () { init(this); });
Emitter.EventEmitter = Emitter;
Emitter.once = (e, type) => new Promise((ok, bad) => {
  if (typeof e.addEventListener === 'function') { e.addEventListener(type, (x) => ok([x]), { once: true }); return; }
  const fail = (x) => { e.removeListener(type, good); bad(x); };
  const good = (...a) => { e.removeListener('error', fail); ok(a); };
  e.once(type, good);
  if (type !== 'error') e.once('error', fail);
});
Emitter.on = async function* (e, type) {
  const l = []; let wake = null;
  e.on(type, (...a) => { l.push(a); if (wake) wake(); });
  for (;;) { while (l.length) yield l.shift(); await new Promise((ok) => { wake = ok; }); }
};
Emitter.setMaxListeners = () => {};
Emitter.getEventListeners = (e, type) => e.listeners(type);

class Event {
  #type; #o; #stop = false;
  constructor(type, o = {}) { this.#type = String(type); this.#o = o || {}; this.target = null; this.currentTarget = null; this.defaultPrevented = false; this.timeStamp = performance.now(); }
  get type() { return this.#type; }
  get bubbles() { return !!this.#o.bubbles; }
  get cancelable() { return !!this.#o.cancelable; }
  preventDefault() { if (this.#o.cancelable) this.defaultPrevented = true; }
  stopPropagation() {}
  stopImmediatePropagation() { this.#stop = true; }
  get _stopped() { return this.#stop; }
}
class CustomEvent extends Event { constructor(t, o) { super(t, o); this.detail = o && o.detail !== undefined ? o.detail : null; } }
class EventTarget {
  #l = new Map();
  addEventListener(type, f, o) {
    if (!f) return;
    const l = this.#l.get(type) || [];
    if (!l.some((x) => x.f === f)) l.push({ f, once: !!(o && o.once) });
    this.#l.set(type, l);
  }
  removeEventListener(type, f) { this.#l.set(type, (this.#l.get(type) || []).filter((x) => x.f !== f)); }
  dispatchEvent(e) {
    e.target = e.currentTarget = this;
    const h = this['on' + e.type];
    if (typeof h === 'function') h.call(this, e);
    for (const x of (this.#l.get(e.type) || []).slice()) {
      if (x.once) this.removeEventListener(e.type, x.f);
      if (typeof x.f === 'function') x.f.call(this, e); else x.f.handleEvent(e);
      if (e._stopped) break;
    }
    return !e.defaultPrevented;
  }
}
const codes = { AbortError: 20, TimeoutError: 23, DataCloneError: 25, InvalidCharacterError: 5, SyntaxError: 12, NotSupportedError: 9 };
class DOMException extends Error {
  #name;
  constructor(msg = '', name = 'Error') { super(msg); this.#name = typeof name === 'object' ? name.name || 'Error' : name; internal.restack(this); }
  get name() { return this.#name === undefined ? 'Error' : this.#name; }
  get code() { return codes[this.#name] || 0; }
}
class AbortSignal extends EventTarget {
  aborted = false; reason = undefined; onabort = null;
  _abort(why) {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = why === undefined ? new DOMException('This operation was aborted', 'AbortError') : why;
    this.dispatchEvent(new Event('abort'));
  }
  throwIfAborted() { if (this.aborted) throw this.reason; }
  static abort(why) { const s = new AbortSignal(); s._abort(why); return s; }
  static timeout(ms) {
    const s = new AbortSignal();
    setTimeout(() => s._abort(new DOMException('The operation was aborted due to timeout', 'TimeoutError')), ms).unref();
    s._at = Date.now() + ms;
    return s;
  }
  static any(l) { const s = new AbortSignal(); for (const x of l) { if (x.aborted) s._abort(x.reason); else x.addEventListener('abort', () => s._abort(x.reason)); } return s; }
}
class AbortController { signal = new AbortSignal(); abort(why) { this.signal._abort(why); } }
Object.assign(Emitter, {});
module.exports = Emitter;
for (const [k, v] of Object.entries({ Event, CustomEvent, EventTarget, DOMException, AbortSignal, AbortController })) Object.defineProperty(Emitter, k, { value: v, configurable: true });
