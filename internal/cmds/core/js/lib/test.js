'use strict';
let n = 0, bad = 0; const began = Date.now(); let left = Promise.resolve();
const show = (name, ms, ok, d) => console.log('    '.repeat(d) + (ok ? '\u2714 ' : '\u2716 ') + name + ' (' + ms.toFixed(6) + 'ms)');
const one = async (name, f, d) => { const t = performance.now(); let ok = true, err; try { await (f && f({ test: (a, b) => one(a, b, d + 1), diagnostic() {}, name, mock: {} })); } catch (e) { ok = false; err = e; } n++; if (!ok) { bad++; process.exitCode = 1; } show(name, performance.now() - t, ok, d); if (err) console.log('  ' + internal.inspect(err).replace(/\n/g, '\n  ')); };
const test = (name, o, f) => { if (typeof name === 'function') { f = name; name = f.name || '<anonymous>'; } else if (typeof o === 'function') f = o; left = left.then(() => one(name, f, 0)); return left; };
process.on('exit', () => { console.log(`\u2139 tests ${n}\n\u2139 suites 0\n\u2139 pass ${n - bad}\n\u2139 fail ${bad}\n\u2139 cancelled 0\n\u2139 skipped 0\n\u2139 todo 0\n\u2139 duration_ms ${Date.now() - began}`); });
module.exports = Object.assign(test, { test, it: test, describe: (name, f) => f(), before: (f) => f(), after() {}, beforeEach() {}, afterEach() {}, mock: {} });
