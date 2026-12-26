'use strict';
const fail = (e, sys, host, all) => { const x = new Error(sys + ' ' + e + ' ' + host); if (sys === 'getaddrinfo') x.errno = -3008; else x.errno = undefined; x.code = e; x.syscall = sys; x.hostname = host; const old = internal.major === 18; x.stack = 'Error: ' + x.message + '\n    at ' + (sys !== 'getaddrinfo' ? 'QueryReqWrap.onresolve [as oncomplete] (node:internal/dns/callback_resolver:45:19)' : all ? 'GetAddrInfoReqWrap.onlookupall [as oncomplete] (node:dns:' + (old ? '118:26)' : '122:26)') : 'GetAddrInfoReqWrap.onlookup [as oncomplete] (node:dns:' + (old ? '107:26)' : '111:26)')); return x; };
function lookup(host, o, cb) {
  if (typeof o === 'function') { cb = o; o = {}; }
  if (host && typeof host !== 'string') throw internal.invalid('"hostname"', 'of type string', host);
  if (typeof cb !== 'function') throw internal.invalid('"callback"', 'of type function', cb);
  if (typeof o === 'number') o = { family: o };
  const ip = internal.isIP(String(host));
  if (ip) { if (o && o.all) process.nextTick(cb, null, [{ address: host, family: ip }]); else process.nextTick(cb, null, host, ip); return; }
  setImmediate(() => {
    let l = internal.lookup(host);
    if (o && o.family) l = l.filter((x) => x.family === o.family);
    if (!l.length) { cb(fail('ENOTFOUND', 'getaddrinfo', host, o && o.all)); return; }
    if (o && o.all) cb(null, l); else cb(null, l[0].address, l[0].family);
  });
}
const records = (sys, family) => (host, o, cb) => { if (typeof o === 'function') cb = o; setImmediate(() => { const l = family ? internal.lookup(host).filter((x) => x.family === family).map((x) => x.address) : []; if (l.length) cb(null, l); else cb(fail('ENOTFOUND', sys, host)); }); };
const all = { lookup, resolve4: records('queryA', 4), resolve6: records('queryAaaa', 6), resolveMx: records('queryMx'), resolveTxt: records('queryTxt'), resolveNs: records('queryNs'), resolveSrv: records('querySrv'), resolveCname: records('queryCname'), reverse: (ip, cb) => setImmediate(() => cb(fail('ENOTFOUND', 'getHostByAddr', ip))) };
all.resolve = (h, t, cb) => { if (typeof t === 'function') { cb = t; t = 'A'; } all[{ A: 'resolve4', AAAA: 'resolve6', MX: 'resolveMx', TXT: 'resolveTxt', NS: 'resolveNs', SRV: 'resolveSrv', CNAME: 'resolveCname' }[t]](h, cb); };
const promises = {};
for (const [k, f] of Object.entries(all)) promises[k] = (...a) => new Promise((ok, bad) => f(...a, (e, v, family) => e ? bad(e) : ok(k === 'lookup' && family ? { address: v, family } : v)));
const getServers = () => internal.servers();
module.exports = { ...all, getServers, setServers() {}, setDefaultResultOrder() {}, promises: { ...promises, getServers }, Resolver: class Resolver { constructor() { Object.assign(this, all, { getServers, setServers() {} }); } }, NODATA: 'ENODATA', NOTFOUND: 'ENOTFOUND' };
