'use strict';
const names = '_http_agent _http_client _http_common _http_incoming _http_outgoing _http_server _stream_duplex _stream_passthrough _stream_readable _stream_transform _stream_wrap _stream_writable _tls_common _tls_wrap assert assert/strict async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns dns/promises domain events fs fs/promises http http2 https inspector inspector/promises module net os path path/posix path/win32 perf_hooks process punycode querystring readline readline/promises repl stream stream/consumers stream/promises stream/web string_decoder sys timers timers/promises tls trace_events tty url util util/types v8 vm wasi worker_threads zlib'.split(' ');
class Module {
  constructor(id = '', parent) { this.id = id; this.path = require('path').dirname(id); this.exports = {}; this.filename = null; this.loaded = false; this.children = []; }
  require(s) { return internal.requireAt(this.filename || process.cwd() + '/x', s); }
  _compile(text, file) { const f = internal.evaluate('(function (exports, require, module, __filename, __dirname) { ' + text + '\n})', file); return f.call(this.exports, this.exports, internal.requirer(file), this, file, require('path').dirname(file)); }
}
const M = internal.callable(Module);
Object.assign(M, { builtinModules: names, isBuiltin: (s) => names.includes(s.replace(/^node:/, '')) || s === 'node:sqlite' || s === 'node:test', createRequire: (f) => internal.requirer(f instanceof URL || String(f).startsWith('file:') ? decodeURIComponent(new URL(f).pathname) : f), Module: M, globalPaths: [], wrap: (s) => '(function (exports, require, module, __filename, __dirname) { ' + s + '\n});', _nodeModulePaths: (d) => internal.requirer(d + '/x').resolve.paths(''), _resolveFilename: (s) => internal.requirer(process.cwd() + '/x').resolve(s), syncBuiltinESMExports() {}, findSourceMap() {}, register() {}, _load: (s) => internal.requireAt(process.cwd() + '/x', s) });
Object.defineProperty(M, '_cache', { get: () => internal.requirer(process.cwd() + '/x').cache });
M._extensions = { '.js'() {}, '.json'() {}, '.node'() {} };
module.exports = M;
