(() => {
const c = CONFIG, d = document, head = c.key ? {} : {'Content-Type': 'application/json'};
const el = (tag, props, ...kids) => { const e = Object.assign(d.createElement(tag), props); e.append(...kids); return e; };
const at = (v, path) => path ? path.split('.').reduce((o, k) => o == null ? o : o[k], v) : v;
const fill = (v, m) => typeof v === 'string' ? v.replace(/\{(user|pass)\}/g, (_, k) => m[k]) : v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => fill(x, m)) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, m)])) : v;
const call = (method, path, body) => fetch(path, {method, body, credentials: 'same-origin', headers: {...head, ...c.headers}});
const app = el('div', {id: 'front'});
const show = (...kids) => app.replaceChildren(...kids);
const cell = v => v == null ? '' : typeof v === 'object' ? JSON.stringify(v).slice(0, 80) : String(v).slice(0, 120);

function list(tab, out) {
  out.replaceChildren('Loading...');
  call('GET', tab.path).then(r => r.json()).then(j => {
    let rows = at(j, tab.at);
    if (rows && !Array.isArray(rows)) rows = Object.entries(rows).map(([name, v]) => v && typeof v === 'object' ? {name, ...v} : {name, value: v});
    if (!rows || !rows.length) return out.replaceChildren('No data');
    const cols = tab.cols || Object.keys(rows[0]).slice(0, 6), more = el('pre');
    out.replaceChildren(el('table', {}, el('tr', {}, ...cols.map(k => el('th', {textContent: k.split('.').pop()}))),
      ...rows.map(x => el('tr', {onclick: () => { more.textContent = JSON.stringify(x, null, 2); }}, ...cols.map(k => el('td', {textContent: cell(typeof x === 'object' ? at(x, k) : x)}))))), more);
  }).catch(() => out.replaceChildren('Failed to load data'));
}

// term is a plain terminal over the socket that Jupyter gives.
async function term(tab, out) {
  const text = el('pre', {className: 'term'}), line = el('input', {autocomplete: 'off', autofocus: true});
  out.replaceChildren(text, line);
  const {name} = await (await call('POST', tab.term)).json();
  const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + tab.path + name);
  ws.onmessage = e => {
    const [kind, data] = JSON.parse(e.data);
    if (kind === 'stdout') text.textContent = (text.textContent + data.replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*\x07|[()].|.)/g, '').replace(/\r/g, '')).slice(-100000);
    line.scrollIntoView();
  };
  line.onkeydown = e => {
    if (e.key !== 'Enter') return;
    ws.send(JSON.stringify(['stdin', line.value + '\r']));
    line.value = '';
  };
  line.focus();
}

const open = (t, out) => (t.term ? term : t.ask ? ask : list)(t, out);

// ask is a box for a prompt: it shows what came back, words or a picture.
function ask(tab, out) {
  const text = el('pre'), line = el('input', {placeholder: tab.name, autocomplete: 'off'}), go = el('button', {textContent: 'Submit'});
  const f = el('form', {}, line, go);
  f.onsubmit = async e => {
    e.preventDefault();
    const said = line.value;
    line.value = '';
    go.disabled = true;
    text.append('> ' + said + '\n');
    const v = await call('POST', tab.path, JSON.stringify(fill(tab.ask, {user: said}))).then(r => r.json()).then(j => at(j, tab.at), () => null);
    text.append(typeof v === 'string' && v.startsWith('iVBOR') ? el('img', {src: 'data:image/png;base64,' + v}) : v == null ? 'Error' : String(v), '\n\n');
    go.disabled = false;
  };
  out.replaceChildren(text, f);
}

function start() {
  const out = el('main'), tabs = c.tabs.map(t => el('a', {href: '#', textContent: t.name, onclick: e => { e.preventDefault(); open(t, out); }}));
  show(el('nav', {}, el('b', {textContent: c.title}), ...tabs), out);
  open(c.tabs[0], out);
}

function form() {
  const user = el('input', {name: 'username', autocomplete: 'username', placeholder: c.user}), pass = el('input', {name: 'password', type: 'password', autocomplete: 'current-password', placeholder: c.pass});
  const note = el('p', {className: 'note'}), go = el('button', {textContent: c.button});
  const f = el('form', {}, el('h1', {textContent: c.heading || c.title}), ...(c.key ? [] : [el('label', {textContent: c.user}), user]), el('label', {textContent: c.pass}), pass, go, note);
  f.onsubmit = async e => {
    e.preventDefault();
    go.disabled = true;
    note.textContent = '';
    try {
      const m = {user: user.value, pass: pass.value};
      if (c.key) head[c.key] = m.pass;
      const r = c.key ? await call('GET', c.login) : await call('POST', c.login, JSON.stringify(fill(c.body, m)));
      const j = await r.json().catch(() => ({}));
      if (r.ok) {
        if (c.token) head.Authorization = 'Bearer ' + at(j, c.token);
        return start();
      }
      note.textContent = c.wrong || j.message || j.detail || 'Login failed';
    } catch { note.textContent = 'Network error'; }
    go.disabled = false;
  };
  show(f);
}

function begin() {
  d.head.append(el('style', {textContent: STYLE + `#front{--c:${c.colour}}` + (c.dark ? '#front{--b:#111217;--p:#1e2028;--t:#d8d9da}' : '')}));
  d.body.append(app);
  if (!c.login) return start();
  c.check ? call('GET', c.check).then(r => r.ok ? start() : form(), form) : form();
}
d.body ? begin() : d.addEventListener('DOMContentLoaded', begin);
})();
