'use strict';
const EE = require('events');
const { Readable, Writable } = require('stream');
const coded = internal.coded;
class ChildProcess extends EE {
  constructor() { super(); this.connected = false; this.signalCode = null; this.exitCode = null; this.killed = false; this.spawnfile = null; this._closes = 1; }
  kill(sig = 'SIGTERM') { if (this.pid && this.exitCode === null && this.signalCode === null) { try { process.kill(this.pid, sig); } catch { return false; } this.killed = true; return true; } return false; }
  ref() {} unref() { internal.forget(this.pid); } send() { return false; } disconnect() {}
  _done() { if (--this._closes === 0) this.emit('close', this.exitCode, this.signalCode); }
}
const envOf = (e) => Object.entries(e || process.env).filter(([, v]) => v !== undefined).map(([k, v]) => k + '=' + v);
function normal(file, args, o) {
  if (!Array.isArray(args)) { if (args !== undefined && args !== null && typeof args === 'object') o = args; args = []; }
  o = { ...o };
  if (typeof file !== 'string') throw internal.invalid('"file"', 'of type string', file);
  if (file === '') throw coded(new TypeError("The argument 'file' cannot be empty. Received ''"), 'ERR_INVALID_ARG_VALUE');
  args = args.map(String);
  if (o.shell) { args = ['-c', [file, ...args].join(' ')]; file = typeof o.shell === 'string' ? o.shell : '/bin/sh'; }
  return [file, args, o];
}
const cwdOf = (c) => c instanceof URL ? decodeURIComponent(c.pathname) : c;
function stdioOf(o, all) {
  let s = o.stdio === undefined || o.stdio === null ? all : o.stdio;
  if (typeof s === 'string') s = [s, s, s];
  s = s.slice();
  while (s.length < 3) s.push(undefined);
  return s.map((x) => x === undefined || x === null || x === 'overlapped' || x === 'ipc' ? 'pipe' : x === process.stdin ? 0 : x === process.stdout ? 1 : x === process.stderr ? 2 : x === 'inherit' ? 'inherit' : typeof x === 'object' && typeof x.fd === 'number' ? x.fd : x);
}
function fdStream(fd) {
  const s = new Readable({ read() { internal.onRead(fd, (b) => { if (b === null) { internal.close(fd); this.push(null); } else if (!this.push(b)) internal.onRead(fd, null); }); }, destroy(e, cb) { internal.close(fd); cb(e); } });
  s.fd = fd; s.resumeLater = true;
  return s;
}
function inStream(fd) {
  return new Writable({ write(b, e, cb) { internal.send(fd, b, cb); }, final(cb) { internal.close(fd); cb(); }, destroy(e, cb) { internal.close(fd); cb(e); } });
}
function fail(syscall, file, args, code) {
  const e = internal.errno(code, syscall + ' ' + file);
  e.path = file; e.spawnargs = args;
  if (syscall === 'spawn') internal.childStack(e, true);
  return e;
}
const closing = ['maybeClose (node:internal/child_process:1101:16);Socket.<anonymous> (node:internal/child_process:456:11);Socket.emit (node:events:519:28);Pipe.<anonymous> (node:net:346:12)', 'maybeClose (node:internal/child_process:1098:16);Socket.<anonymous> (node:internal/child_process:450:11);Socket.emit (node:events:517:28);Pipe.<anonymous> (node:net:350:12)'];
const ended = (cb, a) => internal.within('ChildProcess.exithandler (node:child_process:' + (a[0] ? '424:5' : '410:7') + ');ChildProcess.emit (node:events:519:28);' + closing[0], 'ChildProcess.exithandler (node:child_process:' + (a[0] ? '430:5' : '414:7') + ');ChildProcess.emit (node:events:517:28);' + closing[1], cb, undefined, a);
function spawn(file, args, o) {
  [file, args, o] = normal(file, args, o);
  const c = new ChildProcess(), std = stdioOf(o, ['pipe', 'pipe', 'pipe']);
  c.spawnfile = file; c.spawnargs = [o.argv0 || file, ...args];
  const r = internal.spawn(file, c.spawnargs, envOf(o.env), cwdOf(o.cwd), std.map((x) => x === 'pipe' || x === 'ignore' || x === 'inherit' ? x : Number(x)), !!o.detached);
  c.stdin = r.fds && r.fds[0] !== undefined ? inStream(r.fds[0]) : null;
  c.stdout = r.fds && r.fds[1] !== undefined ? fdStream(r.fds[1]) : null;
  c.stderr = r.fds && r.fds[2] !== undefined ? fdStream(r.fds[2]) : null;
  if (r.error) {
    c.stdout = c.stdout || (std[1] === 'pipe' ? Readable.from([]) : null); c.stderr = c.stderr || (std[2] === 'pipe' ? Readable.from([]) : null); c.stdin = std[0] === 'pipe' ? new Writable() : null;
    process.nextTick(() => { c.exitCode = -2; internal.within('ChildProcess._handle.onexit (node:internal/child_process:291:12);onErrorNT (node:internal/child_process:483:16);process.processTicksAndRejections (node:internal/process/task_queues:90:21)', 'ChildProcess._handle.onexit (node:internal/child_process:290:12);onErrorNT (node:internal/child_process:477:16);process.processTicksAndRejections (node:internal/process/task_queues:82:21)', c.emit, c, ['error', fail('spawn', file, args, r.error)]); c.emit('close', -2, null); });
    c.stdio = [c.stdin, c.stdout, c.stderr];
    return c;
  }
  c.pid = r.pid;
  c.stdio = [c.stdin, c.stdout, c.stderr];
  for (const s of [c.stdout, c.stderr]) if (s) { c._closes++; s.on('close', () => c._done()); }
  process.nextTick(() => c.emit('spawn'));
  internal.onExit(r.pid, (status, sig) => {
    if (sig) c.signalCode = sig; else c.exitCode = status;
    if (c.stdin) c.stdin.destroy();
    internal.within('ChildProcess._handle.onexit (node:internal/child_process:293:12)', 'ChildProcess._handle.onexit (node:internal/child_process:292:12)', c.emit, c, ['exit', c.exitCode, c.signalCode]);
    for (const s of [c.stdout, c.stderr]) if (s && !s.readableFlowing && !s.listenerCount('readable')) s.resume();
    c._done();
  });
  if (o.timeout) setTimeout(() => c.kill(o.killSignal), o.timeout).unref();
  if (o.signal) { const stop = () => { c.kill(); c.emit('error', o.signal.reason); }; if (o.signal.aborted) process.nextTick(stop); else o.signal.addEventListener('abort', stop); }
  return c;
}
function execFile(file, args, o, cb) {
  if (typeof args === 'function') { cb = args; args = []; o = {}; } else if (!Array.isArray(args)) { if (typeof o === 'function') cb = o; o = args || {}; args = []; } else if (typeof o === 'function') { cb = o; o = {}; }
  o = { encoding: 'utf8', timeout: 0, maxBuffer: 1024 * 1024, killSignal: 'SIGTERM', ...o };
  const c = spawn(file, args, o);
  const cmd = [file, ...args].join(' ');
  const text = o.encoding && o.encoding !== 'buffer';
  const out = [[], []]; const size = [0, 0]; let err = null, over = false;
  [c.stdout, c.stderr].forEach((s, i) => { if (s) s.on('data', (b) => { size[i] += b.length; if (size[i] > o.maxBuffer) { if (!err) { err = coded(new RangeError((i ? 'stderr' : 'stdout') + ' maxBuffer length exceeded'), 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'); c.kill(); } return; } out[i].push(b); }); });
  const end = (code, sig) => {
    if (over) return;
    const e = err;
    over = true;
    const [so, se] = out.map((l) => { const b = Buffer.concat(l); return text ? b.toString(o.encoding) : b; });
    if (!cb) return;
    if (!err && code === 0 && sig === null) { ended(cb, [null, so, se]); return; }
    if (!err) { err = new Error('Command failed: ' + (o._cmd || cmd) + '\n' + se); err.code = code < 0 ? internal.errnoName(-code) : code; }
    if (!e) { err.killed = c.killed; err.signal = sig; } err.cmd = o._cmd || cmd;
    if (err.code === undefined) err.code = code;
    if (!e) internal.childStack(err);
    ended(cb, [err, so, se]);
  };
  c.on('close', end);
  c.on('error', (e) => { err = e; if (c.stdout) c.stdout.destroy(); if (c.stderr) c.stderr.destroy(); err.cmd = cmd; end(-1, null); });
  return c;
}
function exec(cmd, o, cb) {
  if (typeof o === 'function') { cb = o; o = {}; }
  if (typeof cmd !== 'string') throw internal.invalid('"command"', 'of type string', cmd);
  return execFile(typeof o?.shell === 'string' ? o.shell : '/bin/sh', ['-c', cmd], { ...o, shell: false, _cmd: cmd }, cb);
}
function spawnSync(file, args, o) {
  [file, args, o] = normal(file, args, o);
  const std = stdioOf(o, ['pipe', 'pipe', 'pipe']);
  const r = internal.spawnSync(file, [o.argv0 || file, ...args], envOf(o.env), cwdOf(o.cwd), std.map((x) => x === 'pipe' || x === 'ignore' || x === 'inherit' ? x : Number(x)), o.input === undefined ? null : typeof o.input === 'string' ? Buffer.from(o.input, o.encoding === 'buffer' ? undefined : o.encoding) : o.input, o.timeout || 0, o.maxBuffer === undefined ? 1024 * 1024 : o.maxBuffer, o.killSignal || 'SIGTERM');
  if (r.output && o.encoding && o.encoding !== 'buffer') r.output = r.output.map((b) => b && b.toString(o.encoding));
  [r.stdout, r.stderr] = r.output ? r.output.slice(1, 3) : internal.major === 18 ? [null, null] : [];
  if (r.error) { r.error = fail('spawnSync', file, args, r.error); if (r.error.code === 'ENOBUFS' || r.error.code === 'ETIMEDOUT') r.error.spawnargs = args; } else delete r.error;
  return r;
}
function check(r, cmd, args) {
  let e;
  if (r.error) { e = r.error; Object.assign(e, r); } else if (r.status !== 0) {
    let m = 'Command failed: ' + (cmd || args.join(' '));
    if (r.stderr && r.stderr.length > 0) m += '\n' + r.stderr.toString();
    e = Object.assign(new Error(m), r);
  }
  return e;
}
function execFileSync(file, args, o) {
  [file, args, o] = normal(file, args, o);
  const show = !o.stdio, r = spawnSync(file, args, o);
  if (show && r.stderr && r.stderr.length) process.stderr.write(r.stderr);
  const e = check(r, undefined, [file, ...args]);
  if (e) throw internal.emitted(e, undefined, 'node:child_process:' + (internal.major === 18 ? 929 : 955) + '\n    throw err;\n    ^');
  return r.stdout;
}
function execSync(cmd, o) {
  if (typeof cmd !== 'string') throw internal.invalid('"command"', 'of type string', cmd);
  o = { ...o };
  const show = !o.stdio, r = spawnSync(cmd, { ...o, shell: typeof o.shell === 'string' ? o.shell : true });
  if (show && r.stderr && r.stderr.length) process.stderr.write(r.stderr);
  const e = check(r, cmd);
  if (e) throw internal.emitted(e, undefined, 'node:child_process:' + (internal.major === 18 ? 965 : 991) + '\n    throw err;\n    ^');
  return r.stdout;
}
function fork(file, args, o) { return spawn(process.execPath, [file, ...(Array.isArray(args) ? args : [])], { stdio: 'inherit', ...(Array.isArray(args) ? o : args) }); }
const custom = Symbol.for('nodejs.util.promisify.custom');
for (const f of [exec, execFile]) Object.defineProperty(f, custom, { value: (...a) => { let c; const p = new Promise((ok, bad) => { c = f(...a, (e, stdout, stderr) => e ? bad(Object.assign(e, { stdout, stderr })) : ok({ stdout, stderr })); }); p.child = c; return p; } });
module.exports = { _forkChild() {}, ChildProcess, exec, execFile, execFileSync, execSync, fork, spawn, spawnSync };
