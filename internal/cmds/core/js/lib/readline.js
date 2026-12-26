'use strict';
const EE = require('events');
class Interface extends EE {
  constructor(input, output) {
    super();
    const o = input && input.input ? input : { input, output };
    this.input = o.input; this.output = o.output; this.terminal = !!(o.terminal ?? (o.output && o.output.isTTY)); this._prompt = o.prompt ?? '> '; this.line = ''; this.closed = false; this._wait = null;
    const { StringDecoder } = require('string_decoder');
    const d = new StringDecoder('utf8');
    let left = '';
    this._data = (b) => { const l = (left + d.write(b)).split(/\r\n|\n|\r/); left = l.pop(); for (const s of l) this._line(s); };
    this._end = () => { if (left) this._line(left); left = ''; this.close(); };
    if (this.input) { this.input.on('data', this._data); this.input.on('end', this._end); }
  }
  _line(s) { if (this._wait) { const f = this._wait; this._wait = null; f(s); } else this.emit('line', s); }
  setPrompt(s) { this._prompt = s; } getPrompt() { return this._prompt; }
  prompt() { if (this.output) this.output.write(this._prompt); this.resume(); }
  question(q, o, cb) { if (typeof o === 'function') cb = o; if (this.closed) throw internal.coded(new Error('readline was closed'), 'ERR_USE_AFTER_CLOSE'); if (this.output) this.output.write(q); this._wait = cb; }
  write(s) { if (typeof s === 'string') this._data(s); }
  pause() { if (this.input && this.input.pause) this.input.pause(); this.emit('pause'); return this; }
  resume() { if (this.input && this.input.resume) this.input.resume(); return this; }
  close() { if (this.closed) return; this.closed = true; if (this.input) { this.input.removeListener('data', this._data); this.input.removeListener('end', this._end); this.input.pause(); if (this.input.unwatch) this.input.unwatch(); } this.emit('close'); }
  async *[Symbol.asyncIterator]() {
    const l = []; let wake = null;
    const go = () => { if (wake) { wake(); wake = null; } };
    this.on('line', (s) => { l.push(s); go(); }); this.on('close', go);
    for (;;) { while (l.length) yield l.shift(); if (this.closed) return; await new Promise((ok) => { wake = ok; }); }
  }
}
const createInterface = (...a) => new Interface(...a);
class PI extends Interface { question(q, o) { return new Promise((ok) => super.question(q, ok)); } }
const cursor = (o, s, cb) => { if (o) o.write(s); if (cb) cb(); return true; };
module.exports = { Interface, createInterface, clearLine: (o, d, cb) => cursor(o, d < 0 ? '\x1b[1K' : d > 0 ? '\x1b[0K' : '\x1b[2K', cb), cursorTo: (o, x, y, cb) => cursor(o, typeof y === 'number' ? '\x1b[' + (y + 1) + ';' + (x + 1) + 'H' : '\x1b[' + (x + 1) + 'G', cb), moveCursor: (o, x, y, cb) => cursor(o, (x > 0 ? '\x1b[' + x + 'C' : x < 0 ? '\x1b[' + -x + 'D' : '') + (y > 0 ? '\x1b[' + y + 'B' : y < 0 ? '\x1b[' + -y + 'A' : ''), cb), clearScreenDown: (o, cb) => cursor(o, '\x1b[0J', cb), emitKeypressEvents() {}, promises: { Interface: PI, createInterface: (...a) => new PI(...a) } };
