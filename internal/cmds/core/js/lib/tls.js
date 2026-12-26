'use strict';
const net = require('net');
class TLSSocket extends net.Socket {
  constructor(s, o) { super(o); this._secure = true; this.encrypted = true; this.authorized = false; }
  getPeerCertificate() { return {}; } getProtocol() { return 'TLSv1.3'; } getCipher() { return { name: 'TLS_AES_256_GCM_SHA384', standardName: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' }; }
}
module.exports = { TLSSocket, connect: (...a) => new TLSSocket().connect(...a), createSecureContext: () => ({}), createServer: net.createServer, rootCertificates: [], DEFAULT_MIN_VERSION: 'TLSv1.2', DEFAULT_MAX_VERSION: 'TLSv1.3' };
