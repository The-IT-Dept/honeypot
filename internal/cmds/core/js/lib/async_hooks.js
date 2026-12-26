'use strict';
class AsyncLocalStorage {
  run(v, f, ...a) { const was = internal.around(new Map([...internal.around() || [], [this, v]])); try { return f(...a); } finally { internal.around(was); } }
  getStore() { const m = internal.around(); return m && m.get(this); }
  enterWith(v) { internal.around(new Map([...internal.around() || [], [this, v]])); }
  exit(f, ...a) { return this.run(undefined, f, ...a); } disable() { this.enterWith(undefined); }
  static bind(f) { return AsyncResource.bind(f); } static snapshot() { const at = internal.around(); return (f, ...a) => { const was = internal.around(at); try { return f(...a); } finally { internal.around(was); } }; }
}
class AsyncResource {
  #at = internal.around();
  constructor(t) { this.type = t; }
  runInAsyncScope(f, t, ...a) { const was = internal.around(this.#at); try { return f.apply(t, a); } finally { internal.around(was); } }
  bind(f) { return (...a) => this.runInAsyncScope(f, undefined, ...a); } static bind(f, t) { return new AsyncResource(t).bind(f); }
  emitDestroy() { return this; } asyncId() { return 2; } triggerAsyncId() { return 1; }
}
module.exports = { AsyncLocalStorage, AsyncResource, createHook: () => ({ enable() { return this; }, disable() { return this; } }), executionAsyncId: () => 1, triggerAsyncId: () => 0, executionAsyncResource: () => ({}) };
