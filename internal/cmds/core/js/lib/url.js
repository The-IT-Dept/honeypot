'use strict';
const enc = (s) => encodeURIComponent(s).replace(/%20/g, '+').replace(/[!'()~]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const dec = (s) => { s = s.replace(/\+/g, ' '); try { return decodeURIComponent(s); } catch { return Buffer.from(unescape(s), 'latin1').toString(); } };
class URLSearchParams {
  #l = []; #url;
  constructor(init, url) {
    this.#url = url;
    if (init === undefined || init === null) return;
    if (typeof init === 'object' || typeof init === 'function') {
      if (typeof init[Symbol.iterator] === 'function') { for (const [k, v] of init) this.#l.push([String(k), String(v)]); } else for (const k of Object.keys(init)) this.#l.push([k, String(init[k])]);
      return;
    }
    init = String(init);
    if (init[0] === '?') init = init.slice(1);
    for (const p of init.split('&')) {
      if (p === '') continue;
      const i = p.indexOf('=');
      this.#l.push(i < 0 ? [dec(p), ''] : [dec(p.slice(0, i)), dec(p.slice(i + 1))]);
    }
  }
  #changed() { if (this.#url) this.#url.search = this.toString(); }
  get size() { return this.#l.length; }
  append(k, v) { this.#l.push([String(k), String(v)]); this.#changed(); }
  delete(k, v) { this.#l = this.#l.filter((x) => x[0] !== String(k) || v !== undefined && x[1] !== String(v)); this.#changed(); }
  get(k) { const x = this.#l.find((x) => x[0] === String(k)); return x ? x[1] : null; }
  getAll(k) { return this.#l.filter((x) => x[0] === String(k)).map((x) => x[1]); }
  has(k, v) { return this.#l.some((x) => x[0] === String(k) && (v === undefined || x[1] === String(v))); }
  set(k, v) {
    const i = this.#l.findIndex((x) => x[0] === String(k));
    if (i < 0) this.#l.push([String(k), String(v)]); else { this.#l[i][1] = String(v); this.#l = this.#l.filter((x, j) => j <= i || x[0] !== String(k)); }
    this.#changed();
  }
  sort() { this.#l.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); this.#changed(); }
  forEach(f, t) { for (const [k, v] of this.#l) f.call(t, v, k, this); }
  *entries() { for (const x of this.#l) yield [x[0], x[1]]; }
  *keys() { for (const x of this.#l) yield x[0]; }
  *values() { for (const x of this.#l) yield x[1]; }
  [Symbol.iterator]() { return this.entries(); }
  toString() { return this.#l.map(([k, v]) => enc(k) + '=' + enc(v)).join('&'); }
  [Symbol.for('nodejs.util.inspect.custom')]() {
    if (!this.#l.length) return 'URLSearchParams {}';
    return 'URLSearchParams { ' + this.#l.map(([k, v]) => internal.inspect(k) + ' => ' + internal.inspect(v)).join(', ') + ' }';
  }
}
function Url() {
  for (const k of ['protocol', 'slashes', 'auth', 'host', 'port', 'hostname', 'hash', 'search', 'query', 'pathname', 'path', 'href']) this[k] = null;
}
function parse(s, query) {
  if (typeof s !== 'string') { if (s && typeof s === 'object') return s; throw internal.invalid('"url"', 'of type string', s); }
  const u = new Url();
  s = String(s).trim();
  let rest = s;
  let m = /^([a-z0-9.+-]+:)/i.exec(rest);
  if (m) { u.protocol = m[1].toLowerCase(); rest = rest.slice(m[1].length); }
  if (rest.startsWith('//') && (u.protocol || /^\/\/[^@/]+@[^@/]+/.test(rest))) {
    u.slashes = true;
    rest = rest.slice(2);
    let i = rest.search(/[/?#]/);
    if (i < 0) i = rest.length;
    let host = rest.slice(0, i);
    rest = rest.slice(i);
    const at = host.lastIndexOf('@');
    if (at >= 0) { u.auth = decodeURIComponent(host.slice(0, at)); host = host.slice(at + 1); }
    m = /:([0-9]*)$/.exec(host);
    if (m) { if (m[1]) u.port = m[1]; host = host.slice(0, m.index); }
    u.hostname = host.toLowerCase().replace(/^\[|\]$/g, '');
    u.host = host.toLowerCase() + (u.port ? ':' + u.port : '');
  }
  let i = rest.indexOf('#');
  if (i >= 0) { u.hash = rest.slice(i); rest = rest.slice(0, i); }
  i = rest.indexOf('?');
  if (i >= 0) { u.search = rest.slice(i); u.query = u.search.slice(1); rest = rest.slice(0, i); }
  if (query) { u.query = require('querystring').parse(u.query || ''); if (!u.search) u.search = ''; }
  u.pathname = rest || (u.slashes && u.host ? '/' : null);
  if (u.pathname || u.search) u.path = (u.pathname || '') + (u.search || '');
  u.href = format(u);
  return u;
}
function format(u) {
  if (typeof u === 'string') u = parse(u);
  if (u instanceof URL) return u.href;
  let p = u.protocol || '';
  if (p && !p.endsWith(':')) p += ':';
  const auth = u.auth ? encodeURIComponent(u.auth).replace(/%3A/i, ':') + '@' : '';
  let host = '';
  if (u.host) host = auth + u.host; else if (u.hostname) host = auth + u.hostname + (u.port ? ':' + u.port : '');
  let search = u.search || (u.query && typeof u.query === 'object' && Object.keys(u.query).length ? '?' + require('querystring').stringify(u.query) : '');
  if (search && search[0] !== '?') search = '?' + search;
  let hash = u.hash || '';
  if (hash && hash[0] !== '#') hash = '#' + hash;
  let path = u.pathname || '';
  if (u.slashes || (!p || /^(https?|ftp|file|wss?):$/.test(p)) && host) { host = '//' + host; if (path && path[0] !== '/') path = '/' + path; }
  return p + host + path + search + hash;
}
module.exports = {
  Url, parse, format, URL, URLSearchParams,
  resolve: (a, b) => { const base = new URL(a, 'resolve://'); const u = new URL(b, base); return u.protocol === 'resolve:' ? u.pathname + u.search + u.hash : u.href; },
  fileURLToPath: (u) => {
    if (typeof u === 'string') u = new URL(u); else if (!u || !u.protocol) throw internal.invalid('"path"', 'of type string or an instance of URL', u);
    if (u.protocol !== 'file:') { throw internal.coded(new TypeError('The URL must be of scheme file'), 'ERR_INVALID_URL_SCHEME'); }
    return decodeURIComponent(u.pathname);
  },
  pathToFileURL: (p) => { if (typeof p !== 'string') throw internal.invalid('"path"', 'of type string', p); return new URL('file://' + encodeURI(require('path').resolve(p)).replace(/[?#]/g, encodeURIComponent)); },
  urlToHttpOptions: (u) => ({ protocol: u.protocol, hostname: u.hostname, hash: u.hash, search: u.search, pathname: u.pathname, path: u.pathname + u.search, href: u.href, port: u.port ? Number(u.port) : undefined }),
  domainToASCII: (s) => { try { return new URL('http://' + s).hostname; } catch { return ''; } },
};
