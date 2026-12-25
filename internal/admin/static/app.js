// What the pages do beyond being pages. Attacker text is only ever put in with textContent.

document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest("input, select, textarea")) return;
  document.querySelector(`nav a[data-key="${CSS.escape(e.key)}"]`)?.click();
});

// The overview replaces its own content with a fresh copy of itself, which the server has escaped like the first.
const refresh = Number(document.querySelector("main[data-refresh]")?.dataset.refresh);
if (refresh) {
  setInterval(async () => {
    if (document.hidden) return;
    try {
      const r = await fetch(location.href);
      if (!r.ok || r.redirected) return;
      const next = new DOMParser().parseFromString(await r.text(), "text/html");
      for (const d of document.querySelectorAll("main details[open][id]")) next.getElementById(d.id)?.setAttribute("open", "");
      document.querySelector("main").replaceWith(document.adoptNode(next.querySelector("main")));
      for (const s of ["#active", "header time"]) document.querySelector(s).textContent = next.querySelector(s).textContent;
    } catch {
      // The honeypot is restarting, or the tunnel is down. The next try may work.
    }
  }, refresh * 1000);
}

document.addEventListener("pointerover", (e) => {
  for (const r of document.querySelectorAll(".charts .read")) r.textContent = "";
  const bar = e.target.closest?.(".hours g");
  if (bar) bar.closest(".pane").querySelector(".read").textContent = bar.dataset.read;
});

const rows = document.getElementById("live-rows");
if (rows) live();

function live() {
  const filter = document.getElementById("live-filter");
  const quiet = document.getElementById("live-quiet");
  const pause = document.getElementById("live-pause");
  const state = document.getElementById("live-state");
  const most = 500;
  let paused = false;
  let waiting = [];

  const fits = (tr) => {
    if (quiet.checked && tr.dataset.kind.startsWith("conn.")) return false;
    return tr.textContent.toLowerCase().includes(filter.value.trim().toLowerCase());
  };
  const cell = (tr, text, name) => {
    const td = tr.insertCell();
    if (name) td.className = name;
    td.textContent = text;
    return td;
  };
  const add = (list) => {
    for (const r of list) {
      const tr = document.createElement("tr");
      tr.dataset.kind = r.kind;
      const at = cell(tr, "");
      const a = document.createElement(r.session ? "a" : "span");
      a.textContent = r.time;
      if (r.session) a.href = "/sessions/" + encodeURIComponent(r.session);
      at.append(a);
      cell(tr, r.source);
      cell(tr, r.service);
      cell(tr, r.kind, "k");
      cell(tr, r.line, "v");
      tr.hidden = !fits(tr);
      rows.prepend(tr);
    }
    while (rows.childElementCount > most) rows.lastElementChild.remove();
  };
  const again = () => { for (const tr of rows.children) tr.hidden = !fits(tr); };
  filter.addEventListener("input", again);
  quiet.addEventListener("change", again);
  document.getElementById("live-form").addEventListener("submit", (e) => e.preventDefault());
  pause.addEventListener("click", () => {
    paused = !paused;
    pause.textContent = paused ? "Resume" : "Pause";
    if (!paused) { add(waiting); waiting = []; }
  });

  const src = new EventSource("/events");
  src.onopen = () => rows.replaceChildren(); // the server begins with the latest events each time
  src.onerror = () => { state.textContent = "disconnected, trying again"; };
  src.onmessage = (m) => {
    const d = JSON.parse(m.data);
    document.getElementById("active").textContent = d.active;
    if (paused) waiting = waiting.concat(d.rows ?? []).slice(-most);
    else add(d.rows ?? []);
    state.textContent = (paused ? `paused, ${waiting.length} waiting` : "connected") + (d.missed ? `, ${d.missed} came too fast to show` : "");
  };
}
