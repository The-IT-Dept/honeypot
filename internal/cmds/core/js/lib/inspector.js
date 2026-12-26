'use strict';
module.exports = { open() {}, close() {}, url: () => undefined, waitForDebugger() {}, console, Session: class Session extends require('events') { connect() {} post(m, p, cb) { if (typeof cb === 'function') setImmediate(cb, null, {}); } disconnect() {} } };
