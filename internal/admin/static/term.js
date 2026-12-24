// A terminal that only draws. It understands what record.Filter lets through and ignores everything else: it answers
// nothing, sets nothing outside itself, and every number in a sequence is held to the size of the screen.

const BLANK = { ch: " ", style: "" };
const HISTORY = 2000; // lines kept above the screen

const clamp = (n, lo, hi) => Math.min(Math.max(n, lo), hi);

export class Terminal {
  constructor(cols = 80, rows = 24) {
    this.cols = clamp(cols | 0, 1, 500);
    this.rows = clamp(rows | 0, 1, 200);
    this.history = [];
    this.reset();
  }

  reset() {
    this.lines = Array.from({ length: this.rows }, () => []);
    this.x = this.y = 0;
    this.top = 0;
    this.bottom = this.rows - 1;
    this.sgr = {};
    this.style = "";
    this.wrap = this.cursor = true;
    this.late = false; // the cursor is past the last column: the next character begins a new line
    this.saved = null;
    this.other = null; // the normal screen, while the alternate one is shown
    this.state = "text";
    this.args = "";
    this.drawing = false; // the line drawing characters
  }

  resize(cols, rows) {
    this.cols = clamp(cols | 0, 1, 500);
    rows = clamp(rows | 0, 1, 200);
    while (this.lines.length > rows) {
      if (this.y > 0) { this.keep(this.lines.shift()); this.y--; } else this.lines.pop();
    }
    while (this.lines.length < rows) this.lines.push([]);
    this.rows = rows;
    this.top = 0;
    this.bottom = rows - 1;
    this.x = Math.min(this.x, this.cols - 1);
    this.y = Math.min(this.y, rows - 1);
    this.late = false;
  }

  keep(line) {
    if (this.other) return;
    this.history.push(line);
    if (this.history.length > HISTORY) this.history.splice(0, HISTORY / 10);
  }

  write(s) {
    for (const ch of s) this[this.state](ch);
  }

  text(ch) {
    const c = ch.codePointAt(0);
    switch (ch) {
      case "\x1b": this.state = "escape"; return;
      case "\r": this.x = 0; this.late = false; return;
      case "\n": this.down(); return;
      case "\b": this.x = Math.max(this.x - 1, 0); this.late = false; return;
      case "\t": this.x = Math.min((this.x | 7) + 1, this.cols - 1); return;
    }
    if (c < 0x20 || (c >= 0x7f && c < 0xa0)) return;
    if (/\p{Cf}|\p{Zl}|\p{Zp}/u.test(ch)) ch = "\ufffd"; // it could reorder or hide its neighbours
    if (/\p{M}/u.test(ch)) { // belongs to the character before it
      const cell = this.lines[this.y][this.x - (this.late ? 0 : 1)];
      if (cell && cell.ch.length < 8) this.lines[this.y][this.x - (this.late ? 0 : 1)] = { ch: cell.ch + ch, style: cell.style };
      return;
    }
    if (this.late) { this.x = 0; this.late = false; this.down(); }
    if (this.drawing && c >= 0x60 && c < 0x7f) ch = "◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·"[c - 0x60];
    const line = this.lines[this.y];
    while (line.length < this.x) line.push(BLANK);
    line[this.x] = { ch, style: this.style };
    if (this.x < this.cols - 1) this.x++;
    else this.late = this.wrap;
  }

  escape(ch) {
    this.state = "text";
    switch (ch) {
      case "[": this.state = "csi"; this.args = ""; break;
      case "(": this.state = "charset"; break;
      case "7": this.save(); break;
      case "8": this.restore(); break;
      case "D": this.down(); break;
      case "E": this.x = 0; this.down(); break;
      case "M":
        if (this.y === this.top) this.scroll(-1);
        else this.y = Math.max(this.y - 1, 0);
        break;
    }
  }

  charset(ch) { this.drawing = ch === "0"; this.state = "text"; }

  csi(ch) {
    if (ch < "@" || ch > "~") {
      if (ch < " " || ch > "~" || this.args.length > 64) this.state = "text";
      else this.args += ch;
      return;
    }
    this.state = "text";
    const a = this.args.split(";").map((v) => (/^\d{1,5}$/.test(v) ? Number(v) : NaN));
    const n = clamp(a[0] || 1, 1, 1000); // counts: nothing means one
    const line = this.lines[this.y];
    const late = this.late;
    this.late = false;
    switch (ch) {
      case "A": this.y = Math.max(this.y - n, this.y >= this.top ? this.top : 0); break;
      case "B": this.y = Math.min(this.y + n, this.y <= this.bottom ? this.bottom : this.rows - 1); break;
      case "C": this.x = Math.min(this.x + n, this.cols - 1); break;
      case "D": this.x = Math.max(this.x - n, 0); break;
      case "E": this.x = 0; this.y = Math.min(this.y + n, this.rows - 1); break;
      case "F": this.x = 0; this.y = Math.max(this.y - n, 0); break;
      case "G": this.x = Math.min(n, this.cols) - 1; break;
      case "d": this.y = Math.min(n, this.rows) - 1; break;
      case "H": case "f":
        this.y = Math.min(n, this.rows) - 1;
        this.x = clamp(a[1] || 1, 1, this.cols) - 1;
        break;
      case "J": this.eraseScreen(a[0] || 0); break;
      case "K": this.eraseLine(line, a[0] || 0); break;
      case "L": case "M":
        if (this.y >= this.top && this.y <= this.bottom) {
          for (let i = 0; i < Math.min(n, this.rows); i++) {
            if (ch === "L") { this.lines.splice(this.bottom, 1); this.lines.splice(this.y, 0, []); }
            else { this.lines.splice(this.y, 1); this.lines.splice(this.bottom, 0, []); }
          }
        }
        break;
      case "P": line.splice(this.x, n); break;
      case "@":
        while (line.length < this.x) line.push(BLANK);
        line.splice(this.x, 0, ...Array(Math.min(n, this.cols)).fill(BLANK));
        line.length = Math.min(line.length, this.cols);
        break;
      case "X":
        for (let i = this.x; i < Math.min(this.x + n, line.length); i++) line[i] = BLANK;
        break;
      case "S": this.scroll(n); break;
      case "T": this.scroll(-n); break;
      case "m": this.late = late; this.colour(a); break;
      case "r": {
        const top = clamp(a[0] || 1, 1, this.rows) - 1;
        const bottom = clamp(a[1] || this.rows, 1, this.rows) - 1;
        if (top < bottom) { this.top = top; this.bottom = bottom; this.x = this.y = 0; }
        break;
      }
      case "h": case "l": this.mode(this.args, ch === "h"); break;
    }
  }

  mode(what, on) {
    if (what === "?25") this.cursor = on;
    if (what === "?7") this.wrap = on;
    if (what === "?1049" && on && !this.other) {
      this.save();
      this.other = { lines: this.lines, saved: this.saved };
      this.lines = Array.from({ length: this.rows }, () => []);
    } else if (what === "?1049" && !on && this.other) {
      this.lines = this.other.lines;
      this.saved = this.other.saved;
      this.other = null;
      while (this.lines.length > this.rows) this.lines.pop();
      while (this.lines.length < this.rows) this.lines.push([]);
      this.restore();
    }
  }

  save() { this.saved = { x: this.x, y: this.y, sgr: { ...this.sgr }, style: this.style }; }

  restore() {
    const s = this.saved ?? { x: 0, y: 0, sgr: {}, style: "" };
    this.x = Math.min(s.x, this.cols - 1);
    this.y = Math.min(s.y, this.rows - 1);
    this.sgr = { ...s.sgr };
    this.style = s.style;
    this.late = false;
  }

  down() {
    this.late = false;
    if (this.y === this.bottom) this.scroll(1);
    else this.y = Math.min(this.y + 1, this.rows - 1);
  }

  scroll(n) {
    for (let i = 0; i < Math.min(Math.abs(n), this.rows); i++) {
      if (n > 0) {
        const [line] = this.lines.splice(this.top, 1);
        if (this.top === 0) this.keep(line);
        this.lines.splice(this.bottom, 0, []);
      } else {
        this.lines.splice(this.bottom, 1);
        this.lines.splice(this.top, 0, []);
      }
    }
  }

  eraseLine(line, how) {
    if (how === 0) line.length = Math.min(line.length, this.x);
    else if (how === 2) line.length = 0;
    else for (let i = 0; i <= Math.min(this.x, line.length - 1); i++) line[i] = BLANK;
  }

  eraseScreen(how) {
    if (how === 3) { this.history = []; return; }
    if (how !== 1) for (let i = how === 2 ? 0 : this.y + 1; i < this.rows; i++) this.lines[i] = [];
    if (how === 1) for (let i = 0; i < this.y; i++) this.lines[i] = [];
    if (how < 2) this.eraseLine(this.lines[this.y], how);
  }

  colour(a) {
    const s = this.sgr;
    for (let i = 0; i < a.length; i++) {
      const v = a[i] || 0;
      if (v === 0) this.sgr = {};
      else if (v === 1) s.bold = true;
      else if (v === 2) s.faint = true;
      else if (v === 3) s.italic = true;
      else if (v === 4) s.under = true;
      else if (v === 7) s.inverse = true;
      else if (v === 22) s.bold = s.faint = false;
      else if (v === 23) s.italic = false;
      else if (v === 24) s.under = false;
      else if (v === 27) s.inverse = false;
      else if (v >= 30 && v < 38) s.fg = v - 30;
      else if (v >= 90 && v < 98) s.fg = v - 82;
      else if (v >= 40 && v < 48) s.bg = v - 40;
      else if (v >= 100 && v < 108) s.bg = v - 92;
      else if (v === 39) delete s.fg;
      else if (v === 49) delete s.bg;
      else if (v === 38 || v === 48) {
        let c;
        if (a[i + 1] === 5) { c = a[i + 2] & 255; i += 2; }
        else if (a[i + 1] === 2) { c = "#" + a.slice(i + 2, i + 5).map((n) => (n & 255).toString(16).padStart(2, "0")).join("").padEnd(6, "0"); i += 4; }
        if (c !== undefined) s[v === 38 ? "fg" : "bg"] = c;
      }
      if (v === 0) return this.colour2(a.slice(i + 1));
    }
    this.style = JSON.stringify(this.sgr);
    if (this.style === "{}") this.style = "";
  }

  colour2(rest) { // after a reset, go on with a clean slate
    if (rest.length) return this.colour(rest);
    this.style = "";
  }

  // snapshot returns the lines as runs of text in one style. The cursor is a run of its own.
  snapshot() {
    const out = [];
    const all = this.other ? this.lines : this.history.concat(this.lines);
    const at = this.other ? this.y : this.history.length + this.y;
    let last = all.length - 1;
    while (last > at && all[last].length === 0) last--;
    for (let i = 0; i <= last; i++) {
      const runs = [];
      const line = all[i];
      const cursor = this.cursor && i === at ? this.x : -1;
      for (let x = 0; x < Math.max(line.length, cursor + 1); x++) {
        const c = line[x] ?? BLANK;
        const prev = runs[runs.length - 1];
        if (x !== cursor && prev && !prev.cursor && prev.style === c.style) prev.text += c.ch;
        else runs.push({ text: c.ch, style: c.style, cursor: x === cursor });
      }
      out.push(runs);
    }
    return out;
  }
}

const BASIC = ["#3b3226", "#e06c5b", "#9fb35a", "#e0b04b", "#6f9fc9", "#b98ac2", "#6fb3a5", "#d8ccb4",
  "#7d6f59", "#ff8f7d", "#c0d676", "#ffd070", "#93c0e8", "#d9abe2", "#90d6c7", "#fff6e2"];

// css turns a colour from the terminal into one for the page. It only ever returns "#rrggbb".
export function css(c) {
  if (typeof c === "string") return /^#[0-9a-f]{6}$/.test(c) ? c : BASIC[7];
  if (c < 16) return BASIC[c];
  const hex = (n) => n.toString(16).padStart(2, "0");
  if (c >= 232) return "#" + hex(8 + (c - 232) * 10).repeat(3);
  c -= 16;
  const level = (n) => (n ? 55 + n * 40 : 0);
  return "#" + hex(level(Math.floor(c / 36))) + hex(level(Math.floor(c / 6) % 6)) + hex(level(c % 6));
}
