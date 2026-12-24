// node --test internal/admin/static/
import assert from "node:assert/strict";
import { test } from "node:test";
import { Terminal, css } from "./term.js";

const text = (t) => t.snapshot().map((l) => l.map((r) => r.text).join("").trimEnd());
const run = (s, cols = 20, rows = 5) => { const t = new Terminal(cols, rows); t.write(s); return t; };

test("plain text, colours and line editing", () => {
  assert.deepEqual(text(run("root# lx\b\x1b[Ks\r\n\x1b[1;31mred\x1b[0m plain")), ["root# ls", "red plain"]);
  const [line] = run("\x1b[1;31mred\x1b[0m plain\x1b[?25l").snapshot();
  assert.deepEqual(line.map((r) => [r.text, r.style]), [["red", '{"bold":true,"fg":1}'], [" plain", ""]]);
});

test("a colour after a reset in the same sequence", () => {
  const [line] = run("\x1b[4m\x1b[0;32mok\x1b[?25l").snapshot();
  assert.equal(line[0].style, '{"fg":2}');
});

test("wrapping, scrolling and history", () => {
  assert.deepEqual(text(run("abcdefg", 5)), ["abcde", "fg"]);
  assert.deepEqual(text(run("abcde\r\nf", 5)), ["abcde", "f"]);
  const t = run("1\r\n2\r\n3\r\n4", 5, 2);
  assert.deepEqual(text(t), ["1", "2", "3", "4"]);
  assert.equal(t.history.length, 2);
});

test("a full-screen program leaves the shell as it was", () => {
  assert.deepEqual(text(run("$ top\x1b[?1049h\x1b[2J\x1b[Hbusy\x1b[?1049l\r\n$")), ["$ top", "$"]);
});

test("a scroll region keeps what is outside it", () => {
  assert.deepEqual(text(run("head\x1b[5;1Hfoot\x1b[2;4r\x1b[2;1Ha\r\nb\r\nc\r\nd\x1b[r\x1b[5;5H")), ["head", "b", "c", "d", "foot"]);
});

test("absurd numbers cost nothing", () => {
  const start = performance.now();
  const t = run("\x1b[99999C\x1b[99999B\x1b[99999@\x1b[99999L\x1b[99999S\x1b[99999T\x1b[99999X\x1b[1;99999r\x1b[" + "9".repeat(1e6) + "m\x1b[38;2;999;999;999mx".repeat(1000));
  t.resize(1e9, 1e9);
  t.resize(-1, NaN);
  assert.ok(t.lines.length <= 200 && t.history.length <= 2000);
  assert.ok(performance.now() - start < 3000);
});

test("characters that reorder or hide text do not get through", () => {
  assert.deepEqual(text(run("a\u202eb\u200bc")), ["a\ufffdb\ufffdc"]);
});

test("colours are colours whatever comes in", () => {
  for (const c of ["red;background:url(x)", "#12", 0, 15, 16, 231, 232, 255]) assert.match(css(c), /^#[0-9a-f]{6}$/);
});

test("random rubbish never throws and never grows", () => {
  let seed = 1;
  const rnd = (n) => (seed = (seed * 48271) % 2147483647) % n;
  const bits = ["\x1b[", "\x1b", ";", "?", "1049", "25", "h", "l", "m", "H", "J", "K", "r", "S", "T", "L", "M", "P", "@", "X", "A", "B", "9", "38;5;", "a", "\n", "\r", "\t", "\b", "(0", "q", "é", "漢", "😀", "\u0301", "7", "8"];
  for (let i = 0; i < 300; i++) {
    const t = new Terminal(1 + rnd(40), 1 + rnd(12));
    for (let k = 0; k < 400; k++) {
      t.write(bits[rnd(bits.length)]);
      if (rnd(50) === 0) t.resize(rnd(60), rnd(20));
      assert.equal(t.lines.length, t.rows);
      assert.ok(t.x >= 0 && t.x < t.cols && t.y >= 0 && t.y < t.rows);
    }
    for (const l of t.lines) assert.ok(l.length <= 500);
    t.snapshot();
  }
});
