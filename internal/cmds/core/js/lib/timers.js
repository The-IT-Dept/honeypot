'use strict';
const stop = (s, bad, f) => { if (s) { if (s.aborted) { f(); bad(s.reason); return; } s.addEventListener('abort', () => { f(); bad(s.reason); }); } };
const promises = {
  setTimeout: (ms, v, o) => new Promise((ok, bad) => { const t = setTimeout(ok, ms, v); if (o && o.ref === false) t.unref(); stop(o && o.signal, bad, () => clearTimeout(t)); }),
  setImmediate: (v) => new Promise((ok) => setImmediate(ok, v)),
  async *setInterval(ms, v) { for (;;) { await promises.setTimeout(ms); yield v; } },
  scheduler: { wait: (ms, o) => promises.setTimeout(ms, undefined, o), yield: () => promises.setImmediate() },
};
module.exports = { setTimeout, clearTimeout, setImmediate, clearImmediate, setInterval, clearInterval, promises };
