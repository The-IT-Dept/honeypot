'use strict';
const str = (v, n) => { if (typeof v !== 'string') throw internal.invalid('"' + n + '"', 'of type string', v); return v; };
const clean = (p, abs) => {
  const out = [];
  for (const s of p.split('/')) if (s === '..') { if (out.length && out[out.length - 1] !== '..') out.pop(); else if (!abs) out.push('..'); } else if (s && s !== '.') out.push(s);
  return out.join('/');
};
function normalize(p) {
  str(p, 'path');
  if (!p) return '.';
  const abs = p[0] === '/', end = p.endsWith('/');
  let s = clean(p, abs);
  if (!s) return abs ? '/' : end ? './' : '.';
  if (end) s += '/';
  return abs ? '/' + s : s;
}
function join(...l) { for (const p of l) str(p, 'path'); const s = l.filter((p) => p).join('/'); return s ? normalize(s) : '.'; }
function resolve(...l) {
  let s = '';
  for (let i = l.length - 1; i >= -1 && s[0] !== '/'; i--) { const p = i < 0 ? process.cwd() : str(l[i], 'paths[' + i + ']'); if (p) s = s ? p + '/' + s : p; }
  return '/' + clean(s, true);
}
function dirname(p) {
  str(p, 'path');
  if (!p) return '.';
  const s = p.replace(/\/+$/, ''), i = s.lastIndexOf('/');
  if (!s) return '/';
  if (i < 0) return '.';
  return s.slice(0, i).replace(/\/+$/, '') || (p.startsWith('//') && !p.startsWith('///') && i === 1 ? '//' : '/');
}
function basename(p, ext) { str(p, 'path'); if (ext !== undefined) str(ext, 'suffix'); let s = p.replace(/\/+$/, ''); s = s.slice(s.lastIndexOf('/') + 1); return ext && s !== ext && s.endsWith(ext) ? s.slice(0, -ext.length) : s; }
function extname(p) { const b = basename(p), i = b.lastIndexOf('.'); return i <= 0 || b === '..' ? '' : b.slice(i); }
const isAbsolute = (p) => str(p, 'path')[0] === '/';
function relative(from, to) {
  for (const [n, v] of [['from', from], ['to', to]]) if (typeof v !== 'string') throw internal.invalid('"' + n + '"', 'of type string', v);
  from = resolve(from).split('/').filter(Boolean); to = resolve(to).split('/').filter(Boolean);
  let i = 0;
  while (i < from.length && i < to.length && from[i] === to[i]) i++;
  return [...from.slice(i).map(() => '..'), ...to.slice(i)].join('/');
}
function parse(p) {
  str(p, 'path');
  const base = basename(p), ext = extname(p), root = p[0] === '/' ? '/' : '', dir = dirname(p);
  return { root, dir: dir === '.' && !p.startsWith('./') ? '' : dir, base, ext, name: ext ? base.slice(0, -ext.length) : base };
}
function format(o) { const base = o.base || (o.name || '') + (o.ext ? (o.ext[0] === '.' ? '' : '.') + o.ext : ''), dir = o.dir || o.root; return dir ? dir === o.root ? dir + base : dir + '/' + base : base; }
const path = { resolve, normalize, isAbsolute, join, relative, toNamespacedPath: (p) => p, dirname, basename, extname, format, parse, sep: '/', delimiter: ':', win32: null, posix: null, _makeLong: (p) => p };
path.posix = path;
path.win32 = { ...path, sep: '\\', delimiter: ';', win32: null, posix: path, isAbsolute: (p) => /^([a-z]:)?[\\/]/i.test(p), basename: (p, e) => basename(p.replace(/\\/g, '/'), e), join: (...l) => join(...l.map((p) => p.replace(/\\/g, '/'))).replace(/\//g, '\\') };
module.exports = path;
