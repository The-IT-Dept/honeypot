'use strict';
const net = require('net');
const { Writable, Readable } = require('stream');
const colors = (env = process.env) => { if (env.NO_COLOR !== undefined || env.NODE_DISABLE_COLORS !== undefined || env.TERM === 'dumb') return 1; if (env.COLORTERM === 'truecolor' || env.COLORTERM === '24bit') return 24; if (/256/.test(env.TERM || '')) return 8; return env.TERM ? 4 : 1; };
const out = (c) => class extends c {
  constructor(fd) { super(); this.fd = fd; this._type = internal.kindOfFd(fd); this.columns = undefined; if (this._type === 'tty') { this.isTTY = true; const w = internal.window(fd); if (w) [this.columns, this.rows] = w; } else delete this.columns; }
  _write(b, e, cb) { try { internal.fs.write(this.fd, b); } catch (x) { cb(x); return; } cb(null); }
  destroy() { return this; } _maybeCloseW() {}
  end(...a) { return super.end(...a); }
  getColorDepth(env) { return colors(env); } hasColors(n = 16) { return 2 ** colors() >= (typeof n === 'number' ? n : 16); } getWindowSize() { return [this.columns, this.rows]; }
  clearLine(d, cb) { this.write(d < 0 ? '\x1b[1K' : d > 0 ? '\x1b[0K' : '\x1b[2K', cb); return true; } cursorTo(x, y, cb) { this.write(typeof y === 'number' ? '\x1b[' + (y + 1) + ';' + (x + 1) + 'H' : '\x1b[' + (x + 1) + 'G', typeof y === 'function' ? y : cb); return true; }
  moveCursor(x, y, cb) { this.write((x < 0 ? '\x1b[' + -x + 'D' : x > 0 ? '\x1b[' + x + 'C' : '') + (y < 0 ? '\x1b[' + -y + 'A' : y > 0 ? '\x1b[' + y + 'B' : ''), cb); return true; } clearScreenDown(cb) { this.write('\x1b[0J', cb); return true; }
  ref() { return this; } unref() { return this; }
};
class WriteStream extends out(Writable) {}
class ReadStream extends Readable {
  constructor(fd) { super(); this.fd = fd; if (internal.isatty(fd)) { this.isTTY = true; this.isRaw = false; } this.path = undefined; }
  _read() {
    internal.onRead(this.fd, (b, err) => {
      if (err) { this.destroy(err); return; }
      if (b === null) { internal.onRead(this.fd, null); this.push(null); return; }
      if (!this.push(b) || this.readableFlowing === false) internal.onRead(this.fd, null);
    });
  }
  pause() { internal.onRead(this.fd, null); this._reading = false; return super.pause(); }
  _destroy(e, cb) { internal.onRead(this.fd, null); cb(e); }
  setRawMode(m) { this.isRaw = !!m; return this; } ref() { return this; } unref() { internal.unref(this.fd); return this; } setBlocking() {}
}
const _std = (fd) => fd === 0 ? new ReadStream(0) : new WriteStream(fd);
module.exports = { isatty: (fd) => internal.isatty(fd), ReadStream, WriteStream, _std };
Object.defineProperty(module.exports, '_std', { enumerable: false });
