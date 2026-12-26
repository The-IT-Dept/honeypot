'use strict';
const young = internal.major !== 18, show = (v) => internal.inspect(v);
class AssertionError extends Error {
  constructor(o) {
    super(o.message); this.generatedMessage = !!o.generated; this.code = 'ERR_ASSERTION'; this.actual = o.actual; this.expected = o.expected; this.operator = o.operator; if (internal.major > 22 || internal.major === 22 && internal.minor > 18) this.diff = 'simple';
    Object.defineProperty(this, 'name', { value: 'AssertionError', enumerable: false, configurable: true, writable: true });
    this.name = 'AssertionError [ERR_ASSERTION]'; internal.restack(this, o.from); this.stack; this.name = 'AssertionError';
    internal.emitted(this, undefined, o.from === assert || o.from === assert.ok ? 'node:' + (young ? 'internal/assert/utils:77' : 'assert:399') + '\n    throw err;\n    ^' : o.operator === 'fail' ? 'node:assert:' + (young ? 202 : 172) + '\n  throw err;\n  ^' : 'node:assert:' + (young ? 150 : 125) + '\n  throw new AssertionError(obj);\n  ^');
  }
}
const no = (from, message, text, actual, expected, operator) => {
  if (message instanceof Error) throw message;
  throw new AssertionError({ message: message === undefined ? text : message, generated: message === undefined, actual, expected, operator, from });
};
const same = (a, b, strict) => internal.deepEqual(a, b, strict);
const assert = function ok(v, m) { if (!v) no(ok, arguments.length ? m : 'No value argument passed to `assert.ok()`', 'The expression evaluated to a falsy value:\n\n  ' + internal.callText() + '\n', v, true, '=='); };
const pair = (name, f, text, op) => { assert[name] = { [name](a, b, m) { if (!f(a, b)) no(assert[name], m, name.startsWith('deep') ? text(long(a), long(b)) : text(show(a), show(b)), a, b, op || name); } }[name]; };
// diff is the lines of both, with those that both have only once.
const diff = (a, b) => {
  const x = a.split('\n'), y = b.split('\n'), out = [];
  if (x.length * y.length > 40000) return x.map((s) => '+ ' + s).concat(y.map((s) => '- ' + s)).join('\n');
  const t = Array.from({ length: x.length + 1 }, () => new Array(y.length + 1).fill(0));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) t[i][j] = x[i] === y[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
  let i = 0, j = 0;
  while (i < x.length || j < y.length) { if (i < x.length && j < y.length && x[i] === y[j]) { out.push('  ' + x[i++]); j++; } else if (j >= y.length || i < x.length && t[i + 1][j] >= t[i][j + 1]) out.push('+ ' + x[i++]); else out.push('- ' + y[j++]); }
  return out.join('\n');
};
const long = (v) => internal.inspect(v, { compact: false, sorted: true, depth: 1000, maxArrayLength: Infinity });
const two = (head) => (a, b) => a.length + b.length < 12 && !(a + b).includes('\n') ? head + '\n\n' + a + ' !== ' + b + '\n' : head + '\n+ actual - expected\n\n' + diff(a, b) + '\n';
pair('strictEqual', Object.is, two('Expected values to be strictly equal:'));
pair('notStrictEqual', (a, b) => !Object.is(a, b), (a) => 'Expected "actual" to be strictly unequal to: ' + a);
pair('deepStrictEqual', (a, b) => same(a, b, true), two('Expected values to be strictly deep-equal:'));
pair('notDeepStrictEqual', (a, b) => !same(a, b, true), (a) => 'Expected "actual" not to be strictly deep-equal to: ' + a);
const legacy = { equal: assert.strictEqual, notEqual: assert.notStrictEqual, deepEqual: assert.deepStrictEqual, notDeepEqual: assert.notDeepStrictEqual };
pair('equal', (a, b) => a == b || a !== a && b !== b, (a, b) => a + ' == ' + b, '==');
pair('notEqual', (a, b) => a != b, (a, b) => a + ' != ' + b, '!=');
pair('deepEqual', (a, b) => same(a, b, false), two('Expected values to be loosely deep-equal:'));
pair('notDeepEqual', (a, b) => !same(a, b, false), (a) => 'Expected "actual" not to be loosely deep-equal to: ' + a);
pair('match', (a, b) => typeof a === 'string' && b.test(a), (a, b) => 'The input did not match the regular expression ' + b + '. Input:\n\n' + a + '\n');
pair('doesNotMatch', (a, b) => typeof a !== 'string' || !b.test(a), (a, b) => 'The input was expected to not match the regular expression ' + b + '. Input:\n\n' + a + '\n');
const fits = (e, want, m) => {
  if (want === undefined || typeof want === 'string') return;
  if (want instanceof RegExp) { if (!want.test(String(e))) no(assert.throws, m, 'The input did not match the regular expression ' + show(want) + '. Input:\n\n' + show(String(e)) + '\n', e, want, 'throws'); } else if (typeof want === 'function') { if (want.prototype !== undefined && e instanceof want) return; if (Error.isPrototypeOf(want)) throw e; if (want.call({}, e) !== true) no(assert.throws, m, 'The validation function is expected to return "true". Received ' + show(want.call({}, e)), e, want, 'throws'); } else for (const k of Object.keys(want)) if (want[k] instanceof RegExp ? !want[k].test(e[k]) : !same(e[k], want[k], true)) no(assert.throws, m, two('Expected values to be strictly deep-equal:')(show(e[k]), show(want[k])), e, want, 'throws');
};
Object.assign(assert, {
  AssertionError, ok: assert,
  fail(m) { no(assert.fail, m, 'Failed', undefined, undefined, 'fail'); },
  ifError(e) { if (e !== null && e !== undefined) no(assert.ifError, undefined, 'ifError got unwanted exception: ' + (e.message || show(e)), e, null, 'ifError'); },
  throws(f, want, m) { let e, bad = false; try { f(); } catch (x) { e = x; bad = true; } if (!bad) no(assert.throws, typeof want === 'string' ? want : m, 'Missing expected exception.', undefined, want, 'throws'); fits(e, want, m); },
  doesNotThrow(f, m) { try { f(); } catch (e) { no(assert.doesNotThrow, typeof m === 'string' ? m : undefined, 'Got unwanted exception.\nActual message: "' + (e && e.message) + '"', e, undefined, 'doesNotThrow'); } },
  async rejects(p, want, m) { let e, bad = false; try { await (typeof p === 'function' ? p() : p); } catch (x) { e = x; bad = true; } if (!bad) no(assert.rejects, m, 'Missing expected rejection.', undefined, want, 'rejects'); fits(e, want, m); },
  async doesNotReject(p) { await (typeof p === 'function' ? p() : p); },
});
assert.strict = Object.assign(function ok(v, m) { assert(v, m); }, assert, { equal: legacy.equal, notEqual: legacy.notEqual, deepEqual: legacy.deepEqual, notDeepEqual: legacy.notDeepEqual });
assert.strict.strict = assert.strict;
module.exports = assert;
