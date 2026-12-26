'use strict';
class Channel { constructor(n) { this.name = n; this._s = []; } get hasSubscribers() { return this._s.length > 0; } subscribe(f) { this._s.push(f); } unsubscribe(f) { this._s = this._s.filter((g) => g !== f); } publish(m) { for (const f of this._s) f(m, this.name); } }
const all = new Map();
const channel = (n) => { if (!all.has(n)) all.set(n, new Channel(n)); return all.get(n); };
module.exports = { channel, hasSubscribers: (n) => channel(n).hasSubscribers, subscribe: (n, f) => channel(n).subscribe(f), unsubscribe: (n, f) => channel(n).unsubscribe(f), Channel };
