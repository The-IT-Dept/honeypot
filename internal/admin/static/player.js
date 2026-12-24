// Plays recordings of terminal sessions. The page gets text nodes and colours, never markup.
import { Terminal, css } from "./term.js";

const LONGEST = 2; // seconds of silence shown

for (const box of document.querySelectorAll(".player")) load(box);

async function load(box) {
  try {
    const r = await fetch(box.dataset.recording);
    if (!r.ok) throw new Error(await r.text());
    const [head, ...events] = (await r.text()).split("\n").filter(Boolean).map((l) => JSON.parse(l));
    if (!events.length) throw new Error("Nothing happened in this terminal.");
    play(box, head, events);
  } catch (e) {
    box.firstElementChild.textContent = e.message;
  }
}

function make(tag, text, attrs = {}) {
  const e = document.createElement(tag);
  e.textContent = text;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

function play(box, head, events) {
  // Long silences are cut short, so the clock here is not the clock of the session.
  let t = 0;
  let before = 0;
  const times = events.map(([at]) => {
    t += Math.min(Math.max(at - before, 0), LONGEST);
    before = at;
    return t;
  });
  const end = t;

  const pre = make("pre", "");
  const screen = make("div", "", { class: "screen", tabindex: "0", role: "region", "aria-label": "The attacker's terminal" });
  const button = make("button", "Play", { type: "button" });
  const seek = make("input", "", { type: "range", min: "0", max: String(end), step: "0.01", "aria-label": "Position" });
  const speed = make("select", "", { "aria-label": "Speed" });
  for (const s of [1, 2, 4, 16]) speed.append(make("option", `${s}x`, { value: String(s) }));
  const clock = make("span", "");
  const controls = make("div", "", { class: "controls" });
  controls.append(button, seek, clock, speed);
  screen.append(pre);
  box.replaceChildren(screen, controls);

  let term;
  let next;
  let now;
  let last = null; // the time of the frame before, while playing

  const to = (when) => {
    if (term === undefined || when < now) {
      term = new Terminal(head.width, head.height);
      next = 0;
    }
    now = when;
    let changed = next === 0;
    for (; next < events.length && times[next] <= now; next++, changed = true) {
      const [, kind, data] = events[next];
      if (kind === "o") term.write(data);
      if (kind === "r") term.resize(...data.split("x").map(Number));
    }
    if (changed) draw(pre, term);
    seek.value = String(now);
    clock.textContent = `${now.toFixed(1)} of ${end.toFixed(1)} s`;
    if (changed) screen.scrollTop = screen.scrollHeight;
  };
  const stop = () => { last = null; button.textContent = now >= end ? "Play again" : "Play"; };
  const frame = (at) => {
    if (last === null) return;
    to(Math.min(now + ((at - last) / 1000) * Number(speed.value), end));
    last = at;
    if (now >= end) stop();
    else requestAnimationFrame(frame);
  };
  button.addEventListener("click", () => {
    if (last !== null) return stop();
    if (now >= end) to(0);
    button.textContent = "Pause";
    last = performance.now();
    requestAnimationFrame(frame);
  });
  seek.addEventListener("input", () => { stop(); to(Number(seek.value)); });
  to(end); // the end shows the most at a glance
  stop();
}

function draw(pre, term) {
  const out = document.createDocumentFragment();
  for (const runs of term.snapshot()) {
    for (const r of runs) {
      if (!r.style && !r.cursor) {
        out.append(r.text);
        continue;
      }
      const e = make("span", r.text);
      if (r.cursor) e.className = "cursor";
      else {
        const s = JSON.parse(r.style);
        let { fg, bg } = s;
        if (s.bold && fg < 8) fg += 8;
        if (s.inverse) [fg, bg] = [bg ?? "#0e0b07", fg ?? "#ece0ca"];
        if (fg !== undefined) e.style.color = css(fg);
        if (bg !== undefined) e.style.backgroundColor = css(bg);
        if (s.bold) e.style.fontWeight = "600";
        if (s.faint) e.style.opacity = "0.65";
        if (s.italic) e.style.fontStyle = "italic";
        if (s.under) e.style.textDecoration = "underline";
      }
      out.append(e);
    }
    out.append("\n");
  }
  pre.replaceChildren(out);
}
