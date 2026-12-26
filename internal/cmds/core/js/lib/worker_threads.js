'use strict';
const EE = require('events');
class Worker extends EE { constructor() { super(); const e = internal.coded(new Error('Worker initialization failure: EAGAIN'), 'ERR_WORKER_INIT_FAILED'); throw e; } }
class MessagePort extends EE { postMessage(v) { const o = this._o; v = structuredClone(v); setImmediate(() => { o.emit('message', v); if (o.onmessage) o.onmessage({ data: v }); }); } close() { this.emit('close'); } start() {} ref() {} unref() {} }
class MessageChannel { constructor() { this.port1 = new MessagePort(); this.port2 = new MessagePort(); this.port1._o = this.port2; this.port2._o = this.port1; } }
module.exports = { isMainThread: true, threadId: 0, parentPort: null, workerData: null, Worker, MessagePort, MessageChannel, resourceLimits: {}, SHARE_ENV: Symbol.for('nodejs.worker_threads.SHARE_ENV'), getEnvironmentData() {}, setEnvironmentData() {}, markAsUntransferable() {}, receiveMessageOnPort() {} };
