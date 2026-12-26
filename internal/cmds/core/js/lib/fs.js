'use strict';
const S = internal.fs;
const F = { UV_FS_SYMLINK_DIR: 1, UV_FS_SYMLINK_JUNCTION: 2, O_RDONLY: 0, O_WRONLY: 1, O_RDWR: 2, UV_DIRENT_UNKNOWN: 0, UV_DIRENT_FILE: 1, UV_DIRENT_DIR: 2, UV_DIRENT_LINK: 3, UV_DIRENT_FIFO: 4, UV_DIRENT_SOCKET: 5, UV_DIRENT_CHAR: 6, UV_DIRENT_BLOCK: 7, S_IFMT: 61440, S_IFREG: 32768, S_IFDIR: 16384, S_IFCHR: 8192, S_IFBLK: 24576, S_IFIFO: 4096, S_IFLNK: 40960, S_IFSOCK: 49152, O_CREAT: 64, O_EXCL: 128, UV_FS_O_FILEMAP: 0, O_NOCTTY: 256, O_TRUNC: 512, O_APPEND: 1024, O_DIRECTORY: 65536, O_NOATIME: 262144, O_NOFOLLOW: 131072, O_SYNC: 1052672, O_DSYNC: 4096, O_DIRECT: 16384, O_NONBLOCK: 2048, S_IRWXU: 448, S_IRUSR: 256, S_IWUSR: 128, S_IXUSR: 64, S_IRWXG: 56, S_IRGRP: 32, S_IWGRP: 16, S_IXGRP: 8, S_IRWXO: 7, S_IROTH: 4, S_IWOTH: 2, S_IXOTH: 1, F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1, UV_FS_COPYFILE_EXCL: 1, COPYFILE_EXCL: 1, UV_FS_COPYFILE_FICLONE: 2, COPYFILE_FICLONE: 2, UV_FS_COPYFILE_FICLONE_FORCE: 4, COPYFILE_FICLONE_FORCE: 4 };
const FLAGS = { r: 0, 'rs': 1052672, 'r+': 2, 'rs+': 1052674, w: 577, wx: 705, xw: 705, 'w+': 578, 'wx+': 706, a: 1089, ax: 1217, 'a+': 1090, 'ax+': 1218, as: 1053761 };
const flagsOf = (f, def) => { if (f === undefined || f === null) return FLAGS[def]; if (typeof f === 'number') return f; if (!(f in FLAGS)) throw internal.coded(new TypeError("The argument 'flags' is invalid. Received " + internal.inspect(f)), 'ERR_INVALID_ARG_VALUE'); return FLAGS[f]; };
const P = (p, n = 'path') => {
  if (typeof p !== 'string') { if (p instanceof URL) { if (p.protocol !== 'file:') throw internal.coded(new TypeError('The URL must be of scheme file'), 'ERR_INVALID_URL_SCHEME'); p = decodeURIComponent(p.pathname); } else if (Buffer.isBuffer(p)) p = p.toString(); else throw internal.invalid('"' + n + '"', 'of type string or an instance of Buffer or URL', p); }
  if (p.includes('\0')) throw internal.coded(new TypeError("The argument '" + n + "' must be a string, Uint8Array, or URL without null bytes. Received " + internal.inspect(p)), 'ERR_INVALID_ARG_VALUE');
  return p;
};
const enc = (o) => typeof o === 'string' ? o : o && o.encoding;
const out = (b, e) => e && e !== 'buffer' ? b.toString(e) : b;
class StatsBase {
  isDirectory() { return this._is(16384); } isFile() { return this._is(32768); } isBlockDevice() { return this._is(24576); } isCharacterDevice() { return this._is(8192); }
  isSymbolicLink() { return this._is(40960); } isFIFO() { return this._is(4096); } isSocket() { return this._is(49152); } _is(t) { return (Number(this.mode) & 61440) === t; }
}
class Stats extends StatsBase {
  constructor(a) {
    super();
    [this.dev, this.mode, this.nlink, this.uid, this.gid, this.rdev] = a;
    this.blksize = 4096; this.ino = a[6]; this.size = a[7]; this.blocks = Math.ceil(a[7] / 4096) * 8;
    [, , , , , , , , this.atimeMs, this.mtimeMs, this.ctimeMs, this.birthtimeMs] = a;
  }
}
for (const [n, ms] of [['atime', 'atimeMs'], ['mtime', 'mtimeMs'], ['ctime', 'ctimeMs'], ['birthtime', 'birthtimeMs']]) Object.defineProperty(Stats.prototype, n, { enumerable: true, configurable: true, get() { return new Date(Math.round(Number(this[ms]))); }, set() {} });
class BigIntStats extends StatsBase {
  constructor(s) { super(); for (const [k, v] of Object.entries(s)) this[k] = BigInt(Math.trunc(v)); for (const k of ['atime', 'mtime', 'ctime', 'birthtime']) this[k + 'Ns'] = this[k + 'Ms'] * 1000000n; }
}
const statOf = (a, o) => a && (o && o.bigint ? new BigIntStats(new Stats(a)) : new Stats(a));
const kType = Symbol('type');
class Dirent {
  constructor(name, dir, type) { this.name = name; this.parentPath = dir; if (internal.major < 24) this.path = dir; this[kType] = type; }
  isDirectory() { return this[kType] === 2; } isFile() { return this[kType] === 1; } isBlockDevice() { return this[kType] === 7; } isCharacterDevice() { return this[kType] === 6; }
  isSymbolicLink() { return this[kType] === 3; } isFIFO() { return this[kType] === 4; } isSocket() { return this[kType] === 5; }
}
function readFileSync(p, o) {
  if (typeof p !== 'number') { P(p); const f = o && o.flag; if (f) closeSync(openSync(p, f)); return out(S.readFile(P(p)), enc(o)); }
  S.stat(p, 'fstat');
  const l = [];
  for (;;) { const b = S.read(p, 65536); if (!b.length) break; l.push(b); }
  return out(Buffer.concat(l), enc(o));
}
const bytes = (d, e) => { if (typeof d === 'string') return Buffer.from(d, e || 'utf8'); if (ArrayBuffer.isView(d)) return d; throw internal.invalid('"data"', 'of type string or an instance of Buffer, TypedArray, or DataView', d); };
function put(p, d, o, def) {
  const b = bytes(d, enc(o));
  if (typeof p === 'number') { S.write(p, b); return; }
  const fd = S.open(P(p), flagsOf(o && o.flag, def), (o && o.mode) ?? 438);
  try { S.write(fd, b); } finally { S.close(fd); }
}
function writeFileSync(p, d, o) { put(p, d, o, 'w'); }
function appendFileSync(p, d, o) { put(p, d, o, 'a'); }
function openSync(p, f, m) { return S.open(P(p), flagsOf(f, 'r'), m ?? 438); }
const fdSure = (fd) => { if (typeof fd !== 'number') throw internal.invalid('"fd"', 'of type number', fd); };
function closeSync(fd) { fdSure(fd); S.close(fd); }
function readSync(fd, b, off, len, pos) { fdSure(fd);
  if (off !== null && typeof off === 'object') ({ offset: off, length: len, position: pos } = off);
  off ??= 0; len ??= b.byteLength - off;
  const r = S.read(fd, len, typeof pos === 'bigint' ? Number(pos) : pos);
  Buffer.from(b.buffer, b.byteOffset, b.byteLength).set(r, off);
  return r.length;
}
function writeSync(fd, b, off, len, pos) {
  if (typeof b === 'string') return S.write(fd, Buffer.from(b, len), typeof off === 'number' ? off : undefined);
  if (off !== null && typeof off === 'object') ({ offset: off, length: len, position: pos } = off);
  off ??= 0; len ??= b.byteLength - off;
  return S.write(fd, Buffer.from(b.buffer, b.byteOffset + off, len), pos);
}
function existsSync(p) { try { return S.stat(P(p), 'stat', true) !== undefined; } catch { return false; } }
function statSync(p, o) { return statOf(S.stat(P(p), 'stat', o && o.throwIfNoEntry === false), o); }
function lstatSync(p, o) { return statOf(S.stat(P(p), 'lstat', o && o.throwIfNoEntry === false), o); }
function fstatSync(fd, o) { return statOf(S.stat(fd, 'fstat'), o); }
function readdirSync(p, o) {
  p = P(p);
  const types = o && o.withFileTypes, l = [];
  const later = [];
  const go = (dir, rel) => {
    for (const [n, t] of S.readdir(dir)) {
      l.push(types ? new Dirent(n, dir, t) : enc(o) === 'buffer' ? Buffer.from(rel + n) : rel + n);
      if (o && o.recursive && t === 2) later.push([dir === '/' ? '/' + n : dir.replace(/\/$/, '') + '/' + n, rel + n + '/']);
    }
  };
  go(p, '');
  while (later.length) go(...later.shift());
  return l;
}
function mkdirSync(p, o) { const m = typeof o === 'object' && o ? o.mode : o; return S.mkdir(P(p), !!(o && o.recursive), m ?? 511); }
function rmdirSync(p, o) { if (o && o.recursive) { S.rm(P(p)); return; } S.rmdir(P(p)); }
function unlinkSync(p) { S.unlink(P(p)); }
function rmSync(p, o) {
  p = P(p);
  const s = S.stat(p, 'lstat', true);
  if (s === undefined) { if (o && o.force) return; S.stat(p, 'lstat'); }
  if ((s[1] & 61440) === 16384 && !(o && o.recursive)) { const e = internal.coded(new Error('Path is a directory: rm returned EISDIR (is a directory) ' + p), 'ERR_FS_EISDIR'); e.name = 'SystemError'; Object.assign(e, { info: { code: 'EISDIR', message: 'is a directory', path: p, syscall: 'rm', errno: 21 }, errno: 21, syscall: 'rm', path: p }); throw e; }
  S.rm(p);
}
function renameSync(a, b) { S.rename(P(a, 'oldPath'), P(b, 'newPath')); }
function copyFileSync(a, b, m) { if (m & 1 && existsSync(b)) { const e = internal.errno('EEXIST', 'copyfile', "EEXIST: file already exists, copyfile '" + a + "' -> '" + b + "'"); e.path = a; e.dest = b; throw e; } S.copy(P(a, 'src'), P(b, 'dest')); }
function cpSync(a, b, o = {}) {
  a = P(a); b = P(b);
  const s = lstatSync(a);
  if (s.isDirectory()) {
    if (!o.recursive) throw internal.coded(new Error('Recursive option not enabled, cannot copy a directory: cp returned EISDIR (' + a + ' is a directory (not copied)) ' + a), 'ERR_FS_EISDIR');
    mkdirSync(b, { recursive: true });
    for (const n of readdirSync(a)) if (!o.filter || o.filter(a + '/' + n, b + '/' + n)) cpSync(a + '/' + n, b + '/' + n, o);
  } else if (s.isSymbolicLink()) { try { unlinkSync(b); } catch {} symlinkSync(readlinkSync(a), b); } else copyFileSync(a, b);
}
function symlinkSync(a, b) { S.symlink(P(a, 'target'), P(b)); }
function linkSync(a, b) { S.link(P(a, 'existingPath'), P(b, 'newPath')); }
function readlinkSync(p, o) { return S.readlink(P(p)); }
function realpathSync(p) { return S.realpath(P(p)); }
realpathSync.native = realpathSync;
function chmodSync(p, m) { S.chmod(P(p), m); }
function chownSync(p, u, g) { S.chown(P(p), u, g); }
function utimesSync(p, a, m) { S.utimes(P(p), a, m); }
function truncateSync(p, n = 0) { if (typeof p === 'number') { S.truncate(p, n); return; } const fd = S.open(P(p), 2, 438); try { S.truncate(fd, n); } finally { S.close(fd); } }
function ftruncateSync(fd, n = 0) { S.truncate(fd, n); }
function accessSync(p, m = 0) { S.access(P(p), m); }
function mkdtempSync(p) { for (;;) { let s = ''; for (let i = 0; i < 6; i++) s += 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'[Math.floor(Math.random() * 62)]; try { S.mkdir(p + s, false, 448); return p + s; } catch (e) { if (e.code !== 'EEXIST') { e.path = p + 'XXXXXX'; e.syscall = 'mkdtemp'; e.message = e.message.replace(p + s, p + 'XXXXXX').replace('mkdir', 'mkdtemp'); throw e; } } } }
class Dir {
  constructor(p) { this.path = p; this._l = readdirSync(p, { withFileTypes: true }); this._i = 0; }
  readSync() { return this._l[this._i++] || null; } read(cb) { if (cb) process.nextTick(cb, null, this.readSync()); else return Promise.resolve(this.readSync()); }
  closeSync() {} close(cb) { if (cb) process.nextTick(cb); else return Promise.resolve(); }
  async *[Symbol.asyncIterator]() { let e; while ((e = this.readSync())) yield e; }
}
const opendirSync = (p) => { try { return new Dir(P(p)); } catch (e) { if (e.syscall) { e.syscall = 'opendir'; e.message = e.message.replace('scandir', 'opendir'); } throw e; } };
function statfsSync(p) { const [size, free] = S.space(P(p)); return { type: 61267, bsize: 4096, blocks: Math.floor(size / 4096), bfree: Math.floor(free / 4096), bavail: Math.floor(free / 4096), files: 0, ffree: 0 }; }
function* walk(dir, base, re) { let l; try { l = S.readdir(dir); } catch { return; } for (const [n, t] of l) { const r = base + n; if (re.test(r)) yield r; if (t === 2) yield* walk(dir + '/' + n, r + '/', re); } }
function globSync(pat, o) { const l = []; for (const q of [].concat(pat)) { const abs = q[0] === '/', re = new RegExp('^' + (abs ? q.slice(1) : q).replace(/[.+^$()|[\]\\]/g, '\\$&').replace(/\{([^}]*)\}/g, (m, a) => '(' + a.replace(/,/g, '|') + ')').replace(/\*\*\/|\*|\?/g, (m) => m === '**/' ? '(?:.*/)?' : m === '*' ? '[^/]*' : '[^/]') + '$'); for (const r of walk(abs ? '/' : (o && o.cwd) || '.', '', re)) l.push(abs ? '/' + r : r); } return l; }
const sync = { appendFile: appendFileSync, access: accessSync, chown: chownSync, chmod: chmodSync, close: closeSync, copyFile: copyFileSync, cp: cpSync, fchown() {}, fchmod() {}, fdatasync() {}, fstat: fstatSync, fsync() {}, ftruncate: ftruncateSync, futimes() {}, glob: globSync, lchown: chownSync, lchmod() {}, link: linkSync, lstat: lstatSync, lutimes() {}, mkdir: mkdirSync, mkdtemp: mkdtempSync, open: openSync, readdir: readdirSync, read: readSync, readFile: readFileSync, readlink: readlinkSync, realpath: realpathSync, rename: renameSync, rm: rmSync, rmdir: rmdirSync, stat: statSync, statfs: statfsSync, symlink: symlinkSync, truncate: truncateSync, unlink: unlinkSync, utimes: utimesSync, writeFile: writeFileSync, write: writeSync, opendir: opendirSync };
// The error of a call that comes back later has no trace.
const late = (e) => { if (internal.major === 18 && e && e.syscall) for (const k of ['syscall', 'path', 'dest']) if (k in e) { const v = e[k]; delete e[k]; e[k] = v; } if (e && e.syscall) Object.defineProperty(e, 'stack', { value: 'Error: ' + e.message, configurable: true, writable: true, enumerable: false }); return e; };
const known = /^ERR_INVALID/;
// above is what is on the stack of node when a call comes back, in 22 and in 18.
function above(n, err) {
  const at = (f, y, o) => ['FSReqCallback.' + f + ' (node:' + y + ')', 'FSReqCallback.' + f + ' (node:' + o + ')'];
  if (/stat$/.test(n)) return err ? at('oncomplete', 'fs:197:21', 'fs:202:21') : at('oncomplete', 'fs:198:5', 'fs:203:5');
  if (n === 'read') return at('wrapper [as oncomplete]', 'fs:671:5', 'fs:677:5');
  if (n === 'write') return at('wrapper [as oncomplete]', 'fs:814:5', 'fs:822:5');
  if (n === 'readFile') return err && err.syscall !== 'read' ? [...at('readFileAfterOpen [as oncomplete]', 'fs:298:13', 'fs:319:13'), 'ReadFileContext'] : err ? at('readFileAfterClose [as oncomplete]', 'internal/fs/read/context:52:12', 'internal/fs/read_file_context:52:12') : at('readFileAfterClose [as oncomplete]', 'internal/fs/read/context:68:3', 'internal/fs/read_file_context:68:3');
  const l = at('oncomplete', 'fs:187:23', 'fs:192:23');
  return err && n === 'writeFile' ? ['node:fs:2384:7;' + l[0], 'node:fs:2288:7;' + l[1]] : l;
}
const fs = {};
for (const [n, f] of Object.entries(sync)) {
  const g = { [n](...a) {
    const one = a.length < 2 && n !== 'read', cb = a.pop();
    if (typeof cb !== 'function') throw internal.invalid('"cb"', 'of type function', one ? undefined : cb);
    let r, err = null;
    try { r = f(...a); } catch (e) { if (known.test(e.code)) throw e; err = late(e); }
    const l = err ? [err] : n === 'read' || n === 'write' ? [null, r, a[1]] : r === undefined ? [null] : [null, r];
    setImmediate(() => { const [y, o, t] = above(n, err); internal.within(y, o, cb, t && Object.create({ constructor: { [t]() {} }[t] }, { callback: { value: cb } }), l); });
  } }[n];
  fs[n] = g; fs[n + 'Sync'] = f.name === n + 'Sync' ? f : Object.defineProperty(f.name ? (...a) => f(...a) : f, 'name', { value: n + 'Sync', configurable: true });
}
fs.realpath.native = fs.realpath;
fs.exists = (p, cb) => setImmediate(() => internal.within('suppressedCallback (node:fs:256:5);FSReqCallback.oncomplete (node:fs:187:23)', 'suppressedCallback (node:fs:267:5);FSReqCallback.oncomplete (node:fs:192:23)', cb, undefined, [existsSync(p)]));
fs.existsSync = existsSync;
fs.readvSync = (fd, l) => l.reduce((n, b) => n + readSync(fd, b), 0); fs.writevSync = (fd, l) => l.reduce((n, b) => n + writeSync(fd, b), 0);
const custom = Symbol.for('nodejs.util.promisify.custom');
fs.exists[custom] = (p) => Promise.resolve(existsSync(p));
fs.read[custom] = (fd, buffer, ...a) => new Promise((ok, bad) => fs.read(fd, buffer, ...a, (e, bytesRead) => e ? bad(e) : ok({ bytesRead, buffer })));
fs.write[custom] = (fd, buffer, ...a) => new Promise((ok, bad) => fs.write(fd, buffer, ...a, (e, bytesWritten) => e ? bad(e) : ok({ bytesWritten, buffer })));
class FileHandle {
  constructor(fd) { this.fd = fd; }
  async read(b, off, len, pos) { if (!ArrayBuffer.isView(b)) { const o = b || {}; b = o.buffer || Buffer.alloc(16384); off = o.offset; len = o.length; pos = o.position; } return { bytesRead: readSync(this.fd, b, off, len, pos), buffer: b }; }
  async write(b, off, len, pos) { return { bytesWritten: writeSync(this.fd, b, off, len, pos), buffer: b }; }
  async readFile(o) { return readFileSync(this.fd, o); } async writeFile(d, o) { put(this.fd, d, o); } async appendFile(d, o) { put(this.fd, d, o); }
  async stat(o) { return fstatSync(this.fd, o); } async truncate(n) { ftruncateSync(this.fd, n); } async sync() {} async datasync() {} async chmod() {}
  async close() { if (this.fd >= 0) S.close(this.fd); this.fd = -1; }
  readLines(o) { return require('readline').createInterface({ input: this.createReadStream(o) }); }
  createReadStream(o) { return createReadStream(null, { ...o, fd: this.fd }); } createWriteStream(o) { return createWriteStream(null, { ...o, fd: this.fd }); }
  [Symbol.asyncDispose]() { return this.close(); }
}
const promises = {};
// where says at which line of node each of them waits.
const where = { stat: '1039:18', lstat: '1030:18', access: '608:10', unlink: '1067:10', mkdir: '860:10', copyFile: '623:10', rename: '786:10', readdir: '957:18', rmdir: '826:10', readlink: '975:10', symlink: '1008:10', statfs: '1048:18', link: '1059:10', chmod: '1086:10', lchown: '1105:10', chown: '1126:10', utimes: '1135:10', realpath: '1172:10', mkdtemp: '1185:10', truncate: '794:14', readFile: '1245:14', writeFile: '1215:14', appendFile: '1215:14' };
const placed = (e, n, p) => {
  const at = (what, l) => '\n    at async ' + what + ' (node:internal/fs/promises:' + l + ')';
  if (internal.major === 18) return;
  const s = !where[n] && n !== 'open' ? '' : n === 'open' ? at('Object.open', '641:25') : (e.syscall === 'open' ? at('open', '641:25') : '') + at(n === 'appendFile' ? 'writeFile' : 'Object.' + n, where[n]);
  Object.defineProperty(e, 'stack', { value: 'Error: ' + e.message + s + internal.waiting(p), configurable: true, writable: true, enumerable: false });
};
for (const n of ['access', 'copyFile', 'cp', 'rename', 'truncate', 'rm', 'rmdir', 'mkdir', 'readdir', 'readlink', 'symlink', 'lstat', 'stat', 'statfs', 'link', 'unlink', 'chmod', 'lchown', 'chown', 'utimes', 'realpath', 'mkdtemp', 'writeFile', 'appendFile', 'readFile', 'opendir', 'glob']) {
  promises[n] = { [n](...a) {
    const p = new Promise((ok, bad) => {
      let r;
      try { if (a[0] instanceof FileHandle) a[0] = a[0].fd; r = sync[n](...a); } catch (e) { late(e); setImmediate(() => { if (e.syscall) placed(e, n, p); bad(e); }); return; }
      setImmediate(ok, r);
    });
    return p;
  } }[n];
}
promises.glob = async function* (p, o) { yield* globSync(p, o); };
promises.open = (f, how, m) => { const p = new Promise((ok, bad) => { try { const h = new FileHandle(openSync(f, how, m)); setImmediate(ok, h); } catch (e) { late(e); setImmediate(() => { if (e.syscall) placed(e, 'open', p); bad(e); }); } }); return p; };
promises.constants = F;
let RS, WS;
const streams = () => {
  if (RS) return;
  const { Readable, Writable } = require('stream');
  RS = class ReadStream extends Readable {
    constructor(p, o) {
      o = typeof o === 'string' ? { encoding: o } : o || {};
      super({ encoding: o.encoding });
      this.path = p === null ? undefined : P(p); this.fd = o.fd ?? null; this.flags = o.flags || 'r'; this.start = o.start; this.end = o.end ?? Infinity; this.bytesRead = 0; this._at = o.start; this._size = o.highWaterMark || 65536; this._auto = o.autoClose !== false;
      process.nextTick(() => { try { if (this.fd === null) this.fd = openSync(this.path, this.flags); } catch (e) { this.destroy(late(e)); return; } this.emit('open', this.fd); this.emit('ready'); this._reading = false; this._soon(); });
    }
    _read() {
      if (this.fd === null) return;
      const left = this.end - (this.start || 0) - this.bytesRead + 1;
      let b;
      try { b = left > 0 ? S.read(this.fd, Math.min(this._size, left), this._at) : null; } catch (e) { this.destroy(late(e)); return; }
      if (b === null || b.length === 0) { this.push(null); return; }
      this.bytesRead += b.length; if (this._at !== undefined) this._at += b.length;
      setImmediate(() => this.push(b));
    }
    _maybeClose() { if (this._auto && this.fd !== null && this.fd > 2) { try { S.close(this.fd); } catch {} this.fd = null; } super._maybeClose(); }
    _destroy(e, cb) { if (this.fd !== null && this.fd > 2) { try { S.close(this.fd); } catch {} this.fd = null; } cb(e); }
    close(cb) { this.destroy(); if (cb) cb(); }
  };
  WS = class WriteStream extends Writable {
    constructor(p, o) {
      o = typeof o === 'string' ? { encoding: o } : o || {};
      super({});
      this.path = p === null ? undefined : P(p); this.fd = o.fd ?? null; this.flags = o.flags || 'w'; this.mode = o.mode ?? 438; this.bytesWritten = 0; this._wait = null;
      process.nextTick(() => { try { if (this.fd === null) this.fd = openSync(this.path, this.flags, this.mode); } catch (e) { this.destroy(late(e)); return; } this.emit('open', this.fd); this.emit('ready'); if (this._wait) { const f = this._wait; this._wait = null; f(); } });
    }
    _write(b, e, cb) { if (this.fd === null) { this._wait = () => this._write(b, e, cb); return; } try { S.write(this.fd, b); this.bytesWritten += b.length; } catch (x) { cb(late(x)); return; } cb(null); }
    _final(cb) { if (this.fd === null) { this._wait = () => this._final(cb); return; } if (this.fd > 2) { try { S.close(this.fd); } catch {} } this.fd = null; cb(null); }
    _destroy(e, cb) { if (this.fd !== null && this.fd > 2) { try { S.close(this.fd); } catch {} } this.fd = null; cb(e); }
    close(cb) { this.end(cb); }
  };
};
const createReadStream = (p, o) => { streams(); return new RS(p, o); };
const createWriteStream = (p, o) => { streams(); return new WS(p, o); };
Object.assign(fs, { createReadStream, createWriteStream, Dirent, Stats, Dir, watch() { const w = new (require('events'))(); w.close = () => {}; return w; }, watchFile() {}, unwatchFile() {}, F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1, constants: F });
for (const [n, f] of [['ReadStream', () => RS], ['WriteStream', () => WS], ['FileReadStream', () => RS], ['FileWriteStream', () => WS]]) Object.defineProperty(fs, n, { enumerable: true, configurable: true, get() { streams(); return f(); } });
Object.defineProperty(fs, 'promises', { enumerable: true, configurable: true, get: () => promises });
module.exports = fs;
