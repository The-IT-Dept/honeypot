'use strict';
const EE = require('events');
module.exports = { connect: (u) => { const s = new EE(); s.close = s.destroy = () => {}; s.request = () => { const r = new (require('stream').Duplex)(); r.write = r.end = () => r; return r; }; process.nextTick(() => s.emit('error', Object.assign(internal.errno('ECONNRESET', 'read'), {}))); return s; }, createServer: (o, f) => require('http').createServer(typeof o === 'function' ? o : f), createSecureServer: (o, f) => require('http').createServer(f), constants: {} };
