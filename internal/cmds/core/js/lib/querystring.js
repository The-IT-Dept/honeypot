'use strict';
const unescapeIt = (s) => { try { return decodeURIComponent(s); } catch { return Buffer.from(unescape(s), 'latin1').toString(); } };
const text = (v) => typeof v === 'string' ? v : typeof v === 'number' && isFinite(v) || typeof v === 'bigint' || typeof v === 'boolean' ? String(v) : '';
const escapeIt = (s) => encodeURIComponent(typeof s === 'string' ? s : text(s));
function parse(s, sep = '&', eq = '=') {
  const o = Object.create(null);
  if (typeof s !== 'string' || s === '') return o;
  for (const p of s.split(sep).slice(0, 1000)) {
    if (p === '') continue;
    const i = p.indexOf(eq);
    const k = unescapeIt((i < 0 ? p : p.slice(0, i)).replace(/\+/g, ' ')), v = i < 0 ? '' : unescapeIt(p.slice(i + eq.length).replace(/\+/g, ' '));
    if (k in o) { if (Array.isArray(o[k])) o[k].push(v); else o[k] = [o[k], v]; } else o[k] = v;
  }
  return o;
}
function stringify(o, sep = '&', eq = '=') {
  if (o === null || typeof o !== 'object') return '';
  return Object.keys(o).map((k) => (Array.isArray(o[k]) ? o[k] : [o[k]]).map((v) => escapeIt(k) + eq + escapeIt(v)).join(sep)).filter(Boolean).join(sep);
}
module.exports = { parse, decode: parse, stringify, encode: stringify, escape: escapeIt, unescape: unescapeIt };
