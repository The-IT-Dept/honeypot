'use strict';
const toASCII = (s) => { try { return new URL('http://' + s).hostname; } catch { return s; } };
module.exports = { version: '2.1.0', toASCII, encode: (s) => toASCII(s).replace(/^xn--/, ''), decode: (s) => s, toUnicode: (s) => s, ucs2: { decode: (s) => [...s].map((c) => c.codePointAt(0)), encode: (l) => String.fromCodePoint(...l) } };
