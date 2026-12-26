'use strict';
class StringDecoder {
  constructor(e) { this.encoding = internal.encoding(e); this._left = Buffer.alloc(0); }
  write(b) {
    if (typeof b === 'string') return b;
    b = Buffer.concat([this._left, b]);
    let n = b.length;
    if (this.encoding === 'utf8') {
      let i = n - 1;
      while (i >= 0 && n - i < 4 && (b[i] & 0xc0) === 0x80) i--;
      if (i >= 0) { const c = b[i], want = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1; if (n - i < want) n = i; }
    } else if (this.encoding === 'utf16le') n -= n % 2; else if (this.encoding === 'base64') n -= n % 3;
    this._left = b.subarray(n);
    return b.toString(this.encoding, 0, n);
  }
  end(b) { const s = b ? this.write(b) : ''; const r = s + this._left.toString(this.encoding); this._left = Buffer.alloc(0); return r; }
}
module.exports = { StringDecoder };
