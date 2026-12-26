'use strict';
const STR = { 1: 'SQL logic error', 5: 'database is locked', 8: 'attempt to write a readonly database', 14: 'unable to open database file', 19: 'constraint failed', 26: 'file is not a database' };
const fail = (m, code) => { const e = new Error(m); e.code = 'ERR_SQLITE_ERROR'; e.errcode = code; e.errstr = STR[code & 255] || 'SQL logic error'; return e; };
const state = (m) => internal.coded(new Error(m), 'ERR_INVALID_STATE');
const pack = (v) => { if (v === null) return null; if (typeof v === 'number') return Number.isInteger(v) ? { i: String(v) } : v; if (typeof v === 'string') return v; if (typeof v === 'bigint') return { i: String(v) }; if (ArrayBuffer.isView(v)) return { b: Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('base64') }; return undefined; };
class DatabaseSync {
  #path; #open = false; #ro; #big;
  constructor(p, o = {}) {
    if (typeof p !== 'string' && !(p instanceof URL) && !ArrayBuffer.isView(p)) throw internal.coded(new TypeError('The "path" argument must be a string, Uint8Array, or URL without null bytes.'), 'ERR_INVALID_ARG_TYPE');
    this.#path = p instanceof URL ? decodeURIComponent(p.pathname) : String(p); if (this.#path !== '' && this.#path !== ':memory:') this.#path = require('path').resolve(this.#path); this.#ro = !!o.readOnly; this.#big = false;
    if (o.open !== false) this.open();
  }
  get isOpen() { return this.#open; } get isTransaction() { return false; }
  open() { if (this.#open) throw state('database is already open'); if (this.#path === ':memory:' || this.#path === '') this.#path = 'mem:' + Math.random(); this.#open = true; try { this._run('open'); } catch (e) { this.#open = false; throw e; } }
  close() { if (!this.#open) throw state('database is not open'); if (this.#path.startsWith('mem:')) internal.sql(JSON.stringify({ do: 'close', path: this.#path })); this.#open = false; }
  [Symbol.dispose]() { if (this.#open) this.close(); }
  _run(what, sql, args, named) {
    if (!this.#open) throw state('database is not open');
    const r = JSON.parse(internal.sql(JSON.stringify({ do: what, path: this.#path, ro: this.#ro, sql, args, named })));
    if (r.error !== undefined) throw fail(r.error, r.code || 1);
    return r;
  }
  exec(s) { if (typeof s !== 'string') throw internal.coded(new TypeError('The "sql" argument must be a string.'), 'ERR_INVALID_ARG_TYPE'); this._run('exec', s); }
  prepare(s) { if (typeof s !== 'string') throw internal.coded(new TypeError('The "sql" argument must be a string.'), 'ERR_INVALID_ARG_TYPE'); this._run('check', s); return new StatementSync(kMake, this, s); }
  location() { return this.#path.startsWith('mem:') ? null : this.#path; }
  function() {} createSession() { return {}; } applyChangeset() { return true; } enableLoadExtension() {} loadExtension() { throw fail('not authorized', 1); }
}
Object.defineProperty(DatabaseSync.prototype, '_run', { enumerable: false });
const kMake = Symbol('make');
class StatementSync {
  #db; #sql; #big = false; #arrays = false;
  constructor(k, db, s) { if (k !== kMake) throw internal.coded(new TypeError('Illegal constructor'), 'ERR_ILLEGAL_CONSTRUCTOR'); this.#db = db; this.#sql = s; }
  #go(a, what) {
    let named;
    if (a.length && a[0] !== null && typeof a[0] === 'object' && !ArrayBuffer.isView(a[0])) named = Object.fromEntries(Object.entries(a.shift()).map(([k, v]) => [k.replace(/^[:@$]/, ''), pack(v)]));
    const l = a.map((v, i) => { const x = pack(v); if (x === undefined) throw internal.coded(new TypeError('Provided value cannot be bound to SQLite parameter ' + (i + 1) + '.'), 'ERR_INVALID_ARG_TYPE'); return x; });
    return this.#db._run(what, this.#sql, l, named);
  }
  #value(v) {
    if (v === null || typeof v !== 'object') return v;
    if (v.b !== undefined) return new Uint8Array(Buffer.from(v.b, 'base64'));
    if (this.#big) return BigInt(v.i);
    const n = Number(v.i);
    if (!Number.isSafeInteger(n)) throw internal.coded(new RangeError('Value is too large to be represented as a JavaScript number: ' + v.i), 'ERR_OUT_OF_RANGE');
    return n;
  }
  #row(r, l) { if (this.#arrays) return l.map((v) => this.#value(v)); const o = Object.create(null); r.cols.forEach((c, i) => { o[c] = this.#value(l[i]); }); return o; }
  all(...a) { const r = this.#go(a, 'all'); return r.rows.map((l) => this.#row(r, l)); }
  get(...a) { const r = this.#go(a, 'get'); return r.rows.length ? this.#row(r, r.rows[0]) : undefined; }
  *iterate(...a) { const r = this.#go(a, 'all'); for (const l of r.rows) yield this.#row(r, l); }
  run(...a) { const r = this.#go(a, 'run'), n = (v) => this.#big ? BigInt(v) : v; return { lastInsertRowid: n(r.last), changes: n(r.changes) }; }
  setReadBigInts(v) { this.#big = v; } setReturnArrays(v) { this.#arrays = v; } setAllowBareNamedParameters() {} setAllowUnknownNamedParameters() {}
  get sourceSQL() { return this.#sql; } get expandedSQL() { return this.#sql; } columns() { return this.#go([], 'get').cols.map((name) => ({ column: name, database: 'main', name, table: null, type: null })); }
}
const nothing = async () => 0;
module.exports = { DatabaseSync, StatementSync, backup: nothing, constants: { SQLITE_CHANGESET_OMIT: 0, SQLITE_CHANGESET_REPLACE: 1, SQLITE_CHANGESET_ABORT: 2 } };
