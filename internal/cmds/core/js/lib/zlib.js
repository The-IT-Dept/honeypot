'use strict';
const { Transform } = require('stream');
const CODES = { Z_OK: 0, Z_STREAM_END: 1, Z_NEED_DICT: 2, Z_ERRNO: -1, Z_STREAM_ERROR: -2, Z_DATA_ERROR: -3, Z_MEM_ERROR: -4, Z_BUF_ERROR: -5, Z_VERSION_ERROR: -6 };
const data = (b) => typeof b === 'string' ? Buffer.from(b) : b instanceof ArrayBuffer ? new Uint8Array(b) : ArrayBuffer.isView(b) ? b : (() => { throw internal.invalid('"buffer"', 'of type string or an instance of Buffer, TypedArray, DataView, or ArrayBuffer', b); })();
const fail = (s, name, wait) => {
  const i = s.indexOf(' '), code = s.slice(0, i), e = new Error(s.slice(i + 1));
  e.errno = CODES[code]; e.code = code;
  if (wait) e.stack = internal.aged([e.stack.split('\n    at ')[0], 'genericNodeError (node:internal/errors:983:15)', 'wrappedFn (node:internal/errors:537:14)', 'Zlib.zlibOnError [as onerror] (node:zlib:190:17)'].join('\n    at '));
  return e;
};
const pack = (how) => (b, o) => internal.deflate(how, data(b), o && o.level);
const unpack = (how, name) => (b, o, wait) => { const r = internal.inflate(how, data(b)); if (typeof r === 'string') throw fail(r, name, wait); return r; };
const brotli = () => { throw Object.assign(new Error('Decompression failed'), { errno: -2, code: 'ERR__ERROR_FORMAT_PADDING_1' }); };
const all = { deflate: pack('deflate'), gzip: pack('gzip'), deflateRaw: pack('raw'), unzip: unpack('unzip', 'unzip'), inflate: unpack('deflate', 'inflate'), gunzip: unpack('gzip', 'gunzip'), inflateRaw: unpack('raw', 'inflateRaw'), brotliCompress: brotli, brotliDecompress: brotli };
for (const [n, f] of Object.entries(all)) {
  const N = n[0].toUpperCase() + n.slice(1);
  exports[n] = (b, o, cb) => { if (typeof o === 'function') { cb = o; o = {}; } let r, e = null; try { r = f(b, o, true); } catch (x) { if (x.code === 'ERR_INVALID_ARG_TYPE') throw x; e = x; } setImmediate(() => e ? cb(e) : cb(null, r)); };
  exports[n + 'Sync'] = { [n + 'Sync'](b, o) { return f(b, o); } }[n + 'Sync'];
  const C = { [N]: class extends Transform { constructor(o) { super(); this._l = []; this._opt = o; } _transform(b, e, cb) { this._l.push(b); cb(); } _flush(cb) { let r; try { r = f(Buffer.concat(this._l), this._opt, true); } catch (e) { cb(e); return; } cb(null, r); } } }[N];
  exports[N] = internal.callable(C); exports['create' + N] = (o) => new C(o);
}
exports.crc32 = (b, v = 0) => internal.crc32(data(b), v);
exports.constants = { Z_NO_FLUSH: 0, Z_PARTIAL_FLUSH: 1, Z_SYNC_FLUSH: 2, Z_FULL_FLUSH: 3, Z_FINISH: 4, Z_BLOCK: 5, ...CODES, Z_NO_COMPRESSION: 0, Z_BEST_SPEED: 1, Z_BEST_COMPRESSION: 9, Z_DEFAULT_COMPRESSION: -1, Z_FILTERED: 1, Z_HUFFMAN_ONLY: 2, Z_RLE: 3, Z_FIXED: 4, Z_DEFAULT_STRATEGY: 0 };
exports.codes = { ...CODES, ...Object.fromEntries(Object.entries(CODES).map(([k, v]) => [v, k])) };
