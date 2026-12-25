import { ART, LABEL, COLOR } from './art.js';

const $ = (id) => document.getElementById(id);
const map = $('map');
// Names and titles come from the devices themselves. Everything that goes into the page passes through here.
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const CARD = { w: 172, h: 142, gap: 14 };
const HEAD = 96; // height of a host's own part, above its guests
const RANK = ['firewall', 'router', 'switch', 'ap', 'hypervisor', 'backup', 'nas', 'gpu', 'server', 'database', 'vault', 'dns', 'certificate', 'security', 'monitor', 'home', 'automation', 'chat', 'web', 'dev', 'vm', 'container', 'workstation', 'phone', 'camera', 'iot', 'printer', 'tv', 'generic'];
const still = $('snap-data'); // set in a snapshot file, which has no server behind it
let data = null, view = null, open = null, size = { w: 1000, h: 700 }, drawn = '', css = '';

const short = (text, n) => (text.length > n ? `${text.slice(0, n - 1)}…` : text);
const ago = (at) => {
  if (!at) return 'never';
  const s = Math.max(0, data.now - at);
  return s < 90 ? 'just now' : s < 5400 ? `${Math.round(s / 60)} minutes ago` : s < 172800 ? `${Math.round(s / 3600)} hours ago` : `${Math.round(s / 86400)} days ago`;
};
const STATE = { up: 'Answers', warn: 'Partly answers', down: 'Does not answer', off: 'Switched off', new: 'Not checked yet' };

// ---------------------------------------------------------------- layout

function shelf(items, limit, gap) {
  // Rows from left to right, a new row when the line is full.
  let x = 0, y = 0, row = 0, width = 0;
  for (const it of items) {
    if (x && x + it.w > limit) { x = 0; y += row + gap; row = 0; }
    Object.assign(it, { x, y });
    x += it.w + gap; row = Math.max(row, it.h); width = Math.max(width, x - gap);
  }
  return { w: width, h: y + row };
}

function pack(items, limit, gap) {
  // Each box goes to the highest free place, so that small ones fill the room beside large ones.
  const put = [];
  for (const it of items) {
    let best = null;
    for (const x of [0, ...put.map((q) => q.x + q.w + gap)]) {
      if (x && x + it.w > limit) continue;
      for (const y of [0, ...put.map((q) => q.y + q.h + gap)]) {
        if (best && (y > best.y || (y === best.y && x >= best.x))) continue;
        if (!put.some((q) => x < q.x + q.w + gap && q.x < x + it.w + gap && y < q.y + q.h + gap && q.y < y + it.h + gap)) best = { x, y };
      }
    }
    put.push(Object.assign(it, best));
  }
  return { w: Math.max(0, ...put.map((q) => q.x + q.w)), h: Math.max(0, ...put.map((q) => q.y + q.h)) };
}

function layout(devices, gateway, room) {
  // Tries several widths and keeps the one that shows the devices largest in this window.
  let best = null;
  for (const lane of [1, 1.8, 3, 5, 9]) {
    for (const all of [1, 1.8, 3, 5, 9]) {
      const plan = arrange(devices, gateway, lane, all);
      const scale = Math.min(room.width / (plan.w + 120), room.height / (plan.h + 370));
      if (!best || scale > best.scale * 1.02) best = { lane, all, scale };
    }
  }
  return arrange(devices, gateway, best.lane, best.all);
}

function arrange(devices, gateway, laneShape, shape) {
  const byId = new Map(devices.map((d) => [d.id, d]));
  const kids = new Map();
  for (const d of devices) if (byId.has(d.parent)) kids.set(d.parent, [...(kids.get(d.parent) || []), d]);
  const order = (a, b) => RANK.indexOf(a.kind) - RANK.indexOf(b.kind) || a.name.localeCompare(b.name, undefined, { numeric: true });
  const gate = devices.find((d) => d.ip && d.ip === gateway && !byId.has(d.parent)) || devices.filter((d) => ['firewall', 'router'].includes(d.kind) && !byId.has(d.parent)).sort(order)[0];
  const build = (d) => {
    const inner = (kids.get(d.id) || []).filter((k) => k !== gate).sort(order).map(build);
    if (!inner.length) return { d, w: CARD.w, h: CARD.h, inner };
    const columns = Math.max(2, Math.min(6, Math.ceil(Math.sqrt(inner.length * 1.6))));
    const box = shelf(inner, columns * (CARD.w + CARD.gap), CARD.gap);
    return { d, inner, w: Math.max(box.w, CARD.w * 2) + 28, h: box.h + HEAD + 18 };
  };
  const lanes = new Map();
  for (const d of devices) {
    if (d === gate || byId.has(d.parent)) continue;
    const key = d.network || 'Address not known';
    lanes.set(key, [...(lanes.get(key) || []), d]);
  }
  // Devices under the gateway stand in their own network, the gateway is above all of them.
  for (const d of (gate && kids.get(gate.id)) || []) { const key = d.network || 'Address not known'; lanes.set(key, [...(lanes.get(key) || []), d]); }
  const boxes = [...lanes].sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true })).map(([title, list]) => {
    const items = list.sort(order).map(build).sort((a, b) => (b.inner.length > 0) - (a.inner.length > 0));
    const area = items.reduce((sum, i) => sum + (i.w + 14) * (i.h + 14), 0);
    const widest = Math.max(...items.map((i) => i.w));
    const box = pack(items, Math.max(widest, Math.sqrt(area * laneShape), items.length > 1 ? 372 : 0), CARD.gap);
    return { title, items, count: list.length + list.reduce((n, d) => n + (kids.get(d.id) || []).length, 0), w: Math.max(box.w, 330) + 44, h: box.h + 84 };
  });
  const area = boxes.reduce((sum, b) => sum + (b.w + 60) * (b.h + 60), 0);
  const all = shelf(boxes, Math.max(0, ...boxes.map((b) => b.w), Math.sqrt(area * shape)), 70);
  return { gate, boxes, w: Math.max(all.w, 260), h: all.h };
}

// ---------------------------------------------------------------- drawing

function bars(d, x, y, w) {
  const step = w / 24;
  return Array.from({ length: 24 }, (_, i) => {
    const pair = [d.history[i * 2], d.history[i * 2 + 1]].filter(Boolean);
    const up = pair.length ? Math.min(...pair.map((v) => v[0])) : null;
    return `<rect x="${(x + i * step).toFixed(1)}" y="${y}" width="${(step - 1.6).toFixed(1)}" height="7" rx="1.4" fill="${up === null ? '#24334f' : up > 0.99 ? '#2fae84' : up > 0.5 ? '#fbbf24' : '#ff5370'}"/>`;
  }).join('');
}

const said = (d) => `${d.name}, ${LABEL[d.kind]}, ${d.ip || 'address not known'}, ${STATE[d.status]}`;
const mark = (d, x, y) => (d.status === 'down' ? `<path d="M${x - 6} ${y - 6}l12 12m0-12l-12 12" stroke="#ff5370" stroke-width="3.4" stroke-linecap="round"/>`
  : d.status === 'warn' ? `<path d="M${x} ${y - 8}l8.5 15h-17z" fill="#fbbf24"/>` : `<circle cx="${x}" cy="${y}" r="5" fill="${d.status === 'up' ? '#34d399' : '#51648a'}"/>`);

function device(node, x, y) {
  const { d } = node;
  const attrs = `class="dev ${d.status} ${open === d.id ? 'open' : ''}" data-id="${d.id}" tabindex="0" role="button" aria-label="${esc(said(d))}" style="--k:${COLOR[d.kind]}" transform="translate(${x} ${y})"`;
  const flag = d.new ? '<rect x="10" y="9" width="32" height="15" rx="4" fill="#00d4ff"/><text x="26" y="20" text-anchor="middle" class="flag">NEW</text>' : '';
  if (node.inner.length) {
    const down = node.inner.filter((n) => n.d.status === 'down').length;
    return `<g ${attrs}><rect width="${node.w}" height="${node.h}" rx="14" class="host"/><g class="art" transform="translate(14 14)">${ART[d.kind]}</g>` +
      `<text x="176" y="36" class="name" font-size="17">${esc(short(d.name, 20))}</text><text x="176" y="55" class="mono addr">${esc(d.ip || '')}</text><text x="176" y="73" class="kind">${node.inner.length} guests${down ? `, ${down} not answering` : ''}</text>${mark(d, node.w - 20, 22)}${flag}</g>` +
      node.inner.map((n) => device(n, x + 14 + n.x, y + HEAD + n.y)).join('');
  }
  return `<g ${attrs}><rect width="${CARD.w}" height="${CARD.h}" rx="11" class="card"/><g class="art" transform="translate(12 12)">${ART[d.kind]}</g>${mark(d, CARD.w - 14, 14)}${flag}` +
    `<text x="12" y="96" class="name">${esc(short(d.name, 17))}</text><text x="12" y="112" class="mono addr">${esc(d.ip || 'address not known')}</text>` +
    `<text x="${CARD.w - 12}" y="112" text-anchor="end" class="mono addr">${d.ms == null ? '' : `${d.ms < 10 ? d.ms.toFixed(1) : Math.round(d.ms)} ms`}</text>${bars(d, 12, 124, CARD.w - 24)}</g>`;
}

function draw() {
  const plan = layout(data.devices.filter((d) => !d.hidden), data.gateway, map.getBoundingClientRect());
  const middle = plan.w / 2, top = 330;
  const wire = (d, cut) => `<path d="${d}" class="link${cut ? ' cut' : ''}"/>${cut ? '' : `<path d="${d}" class="flow"/>`}`;
  let links = '', nodes = '';
  const gateNode = plan.gate && { d: plan.gate, inner: [] };
  const spine = top - 40;
  if (plan.gate) links += wire(`M${middle} 76V120`, plan.gate.status === 'down');
  const rows = [...new Set(plan.boxes.map((b) => b.y))];
  for (const b of plan.boxes) {
    const x = b.x + 60, y = top + b.y;
    const down = b.items.length > 0 && b.items.every((i) => i.d.status === 'down');
    // The first row hangs on the spine. Rows below are reached along the left edge.
    const row = rows.indexOf(b.y);
    links += row === 0 ? wire(`M${middle} ${plan.gate ? 262 : 76}V${spine}H${x + b.w / 2}V${y}`, down)
      : wire(`M${middle} ${plan.gate ? 262 : 76}V${spine}H24V${y - 34}H${x + b.w / 2}V${y}`, down);
    nodes += `<rect x="${x}" y="${y}" width="${b.w}" height="${b.h}" rx="20" class="lane"/><text x="${x + 22}" y="${y + 34}" class="laneTitle">${esc(b.title)}</text><text x="${x + 22}" y="${y + 53}" class="laneInfo">${b.count} device${b.count === 1 ? '' : 's'}</text>`;
    nodes += b.items.map((n) => device(n, x + 22 + n.x, y + 66 + n.y)).join('');
  }
  nodes += `<g class="up" style="--k:${COLOR.internet}" transform="translate(${middle - 74} 6)"><g class="art">${ART.internet}</g></g>`;
  if (gateNode) nodes += device(gateNode, middle - CARD.w / 2, 120);
  size = { w: plan.w + 120, h: top + plan.h + 40 };
  map.innerHTML = `<style>${css}</style><g id="links">${links}</g>${nodes}`;
  filter();
}

function filter() {
  const words = $('search').value.toLowerCase().split(/\s+/).filter(Boolean);
  const problems = $('problems').getAttribute('aria-pressed') === 'true';
  const byId = new Map(data.devices.map((d) => [String(d.id), d]));
  for (const el of map.querySelectorAll('.dev')) {
    const d = byId.get(el.dataset.id);
    const text = `${d.name} ${d.ip} ${d.kind} ${LABEL[d.kind]} ${d.vendor} ${d.title} ${Object.entries(d.ports).flat().join(' ')}`.toLowerCase();
    el.classList.toggle('dim', !words.every((w) => text.includes(w)) || (problems && !['down', 'warn'].includes(d.status)));
  }
}

// ---------------------------------------------------------------- details

const WEB = { 80: 'http', 443: 'https', 3000: 'http', 5000: 'http', 8006: 'https', 8007: 'https', 8080: 'http', 8123: 'http', 8443: 'https', 9000: 'http', 9090: 'http', 32400: 'http' };

function details() {
  const side = $('side');
  const d = data.devices.find((v) => v.id === open);
  if (!d) { side.innerHTML = ''; return; }
  const ports = Object.entries(d.ports).map(([port, name]) => (WEB[port] ? `<a href="${WEB[port]}://${esc(d.ip)}:${port}/" target="_blank" rel="noopener noreferrer">${port} ${esc(name)}</a>` : `<span>${port} ${esc(name)}</span>`)
    + (data.editable ? `<button class="forget" data-port="${port}" title="Stop watching port ${port}" aria-label="Stop watching port ${port}">✕</button>` : '')).join('');
  const events = data.events.filter((e) => e.device === d.id).slice(0, 12).map((e) => `<li>${esc(e.text)}<time>${ago(e.at)}</time></li>`).join('');
  const times = d.history.map((v) => (v ? v[1] : null));
  const most = Math.max(1, ...times.filter((t) => t != null));
  const line = times.map((t, i) => (t == null ? null : `${(i / 47) * 300},${(52 - (t / most) * 46).toFixed(1)}`));
  const path = line.reduce((out, at, i) => (at ? `${out}${i && line[i - 1] ? 'L' : 'M'}${at}` : out), '');
  const others = data.devices.filter((v) => v.id !== d.id && !v.hidden).sort((a, b) => a.name.localeCompare(b.name));
  side.innerHTML = `<button class="close" aria-label="Close details">✕</button><h2>${esc(d.name)}</h2><div>${esc(LABEL[d.kind])}</div>
    <svg class="art ${d.status}" viewBox="-6 -8 160 80" style="--k:${COLOR[d.kind]}" aria-hidden="true"><style>${css}</style><g class="art">${ART[d.kind]}</g></svg>
    <dl><dt>State</dt><dd class="state"><i class="${d.status}"></i>${STATE[d.status]}${d.status === 'down' ? `, since ${ago(d.changed)}` : ''}</dd><dt>Address</dt><dd>${esc(d.ip || 'not known')}</dd>
    ${d.mac ? `<dt>Hardware</dt><dd>${esc(d.mac)}${d.vendor ? `, ${esc(d.vendor)}` : ''}</dd>` : ''}${d.title ? `<dt>Its page says</dt><dd>${esc(d.title)}</dd>` : ''}
    <dt>Reachable, 7 days</dt><dd>${d.uptime == null ? 'no checks yet' : `${(Math.floor(d.uptime * 1000) / 10).toFixed(1)} %`}</dd><dt>First seen</dt><dd>${ago(d.first_seen)}</dd></dl>
    ${ports ? `<h3>Open ports</h3><div class="chips">${ports}</div>` : ''}
    ${path ? `<h3>Answer time in the last 24 hours, up to ${most < 10 ? most.toFixed(1) : Math.round(most)} ms</h3><svg viewBox="0 0 300 56" width="100%" role="img" aria-label="Answer time in the last 24 hours"><path d="M0 52H300" stroke="#263855"/><path d="${path}" fill="none" stroke="#00d4ff" stroke-width="2" stroke-linejoin="round"/></svg>` : ''}
    ${events ? `<h3>What happened</h3><ul>${events}</ul>` : ''}
    ${data.editable ? `<h3>Correct this device</h3><form><label>Name<input name="name" maxlength="60" value="${esc(d.name)}"></label><label>Kind<select name="kind">${Object.keys(LABEL).filter((k) => k !== 'internet').map((k) => `<option value="${k}"${k === d.kind ? ' selected' : ''}>${LABEL[k]}</option>`).join('')}</select></label>
    <label>Runs on<select name="parent"><option value="">nothing, it stands alone</option>${others.map((v) => `<option value="${v.id}"${v.id === d.parent ? ' selected' : ''}>${esc(v.name)}</option>`).join('')}</select></label><button>Save</button><button type="button" class="hide">Hide from the map</button></form>` : ''}`;
  side.querySelector('.close').onclick = () => show(null);
  const form = side.querySelector('form');
  if (!form) return;
  const send = async (change) => { if (await post(`api/device/${d.id}`, change)) { document.activeElement?.blur(); await load(); } };
  form.onsubmit = (event) => {
    event.preventDefault();
    // Only what was changed is sent, so that an untouched name keeps following the network.
    const value = { name: form.name.value, kind: form.kind.value, parent: form.parent.value ? Number(form.parent.value) : null };
    send(Object.fromEntries(Object.entries(value).filter(([key, v]) => v !== (d[key] ?? null))));
  };
  for (const b of side.querySelectorAll('.forget')) b.onclick = () => send({ forget_port: Number(b.dataset.port) });
  form.querySelector('.hide').onclick = () => { show(null); send({ hidden: true }); };
}

function show(id) {
  const before = open;
  open = id;
  for (const el of map.querySelectorAll('.dev')) el.classList.toggle('open', Number(el.dataset.id) === id);
  details();
  if (id === null && before !== null) map.querySelector(`[data-id="${before}"]`)?.focus();
}

async function post(path, body = {}) {
  try {
    const reply = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!reply.ok) $('notice').textContent = (await reply.json()).error || 'That did not work.';
    return reply.ok;
  } catch { $('notice').textContent = 'Network Atlas does not answer.'; return false; }
}

// ---------------------------------------------------------------- moving around

function place() { map.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`); }
function fit() {
  const box = map.getBoundingClientRect(), side = open !== null && box.width > 700 ? 350 : 0;
  const scale = Math.max(size.w / Math.max(200, box.width - side), size.h / box.height);
  view = { w: box.width * scale, h: box.height * scale };
  view.x = (size.w - (box.width - side) * scale) / 2; view.y = (size.h - view.h) / 2;
  place();
}
function zoom(factor, px, py) {
  const box = map.getBoundingClientRect();
  const fx = (px ?? box.width / 2) / box.width, fy = (py ?? box.height / 2) / box.height;
  const w = Math.min(size.w * 4, Math.max(260, view.w * factor)), h = w * (box.height / box.width);
  view = { x: view.x + (view.w - w) * fx, y: view.y + (view.h - h) * fy, w, h, touched: true };
  place();
}
const fingers = new Map();
let moved = 0;
map.addEventListener('wheel', (e) => { e.preventDefault(); const b = map.getBoundingClientRect(); zoom(Math.exp(Math.max(-60, Math.min(60, e.deltaY)) * 0.004), e.clientX - b.left, e.clientY - b.top); }, { passive: false });
map.addEventListener('pointerdown', (e) => { if (e.button) return; if (!fingers.size) moved = 0; fingers.set(e.pointerId, [e.clientX, e.clientY]); });
addEventListener('pointermove', (e) => {
  const old = fingers.get(e.pointerId);
  if (!old) return;
  const box = map.getBoundingClientRect(), at = [e.clientX, e.clientY];
  if (fingers.size === 2) {
    const other = [...fingers].find(([id]) => id !== e.pointerId)[1], far = (a) => Math.hypot(a[0] - other[0], a[1] - other[1]) || 1;
    zoom(far(old) / far(at), (at[0] + other[0]) / 2 - box.left, (at[1] + other[1]) / 2 - box.top);
  } else { view.x -= (at[0] - old[0]) * view.w / box.width; view.y -= (at[1] - old[1]) * view.h / box.height; view.touched = true; place(); }
  moved += Math.hypot(at[0] - old[0], at[1] - old[1]);
  if (moved > 5) map.classList.add('drag');
  fingers.set(e.pointerId, at);
});
for (const kind of ['pointerup', 'pointercancel']) addEventListener(kind, (e) => { fingers.delete(e.pointerId); map.classList.remove('drag'); });
map.addEventListener('click', (e) => { if (moved < 6) { const el = e.target.closest('.dev'); show(el ? Number(el.dataset.id) : null); } });
map.addEventListener('keydown', (e) => { const el = e.target.closest('.dev'); if (el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); show(Number(el.dataset.id)); $('side').querySelector('.close')?.focus(); } });
map.addEventListener('focusin', (e) => {
  // Keyboard users see the device they are on.
  const el = e.target.closest('.dev');
  if (!el || !el.matches(':focus-visible')) return;
  const [x, y] = el.getAttribute('transform').match(/[\d.-]+/g).map(Number);
  if (x < view.x || y < view.y || x + CARD.w > view.x + view.w || y + CARD.h > view.y + view.h) { view.x = x + CARD.w / 2 - view.w / 2; view.y = y + CARD.h / 2 - view.h / 2; place(); }
});
addEventListener('keydown', (e) => { if (e.key === 'Escape' && open !== null) { e.preventDefault(); show(null); } });
addEventListener('resize', () => { if (data) { draw(); details(); fit(); } });
$('in').onclick = () => zoom(0.75); $('out').onclick = () => zoom(1.33); $('fit').onclick = fit;
$('search').oninput = filter;
$('problems').onclick = (e) => { e.currentTarget.setAttribute('aria-pressed', String(e.currentTarget.getAttribute('aria-pressed') !== 'true')); filter(); };
$('rescan').onclick = async () => { if (await post('api/scan')) setTimeout(load, 1200); };
$('save').onclick = () => {
  const copy = map.cloneNode(true);
  for (const [k, v] of Object.entries({ xmlns: 'http://www.w3.org/2000/svg', viewBox: `0 0 ${size.w} ${size.h}`, width: size.w, height: size.h, style: 'background:#0a0f1a' })) copy.setAttribute(k, v);
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], { type: 'image/svg+xml' }));
  link.download = 'network-atlas.svg'; link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
};

// ---------------------------------------------------------------- loading

async function load() {
  if (still) data = JSON.parse(still.textContent);
  else try {
    const reply = await fetch('api/atlas');
    if (!reply.ok) throw new Error(String(reply.status));
    data = await reply.json();
  } catch { $('notice').textContent = 'Network Atlas does not answer. What you see may be out of date.'; return; }
  const shown = data.devices.filter((d) => !d.hidden), count = (s) => shown.filter((d) => d.status === s).length;
  const late = !still && data.watched && data.now - data.watched > 600;
  $('notice').textContent = data.blind ? 'Nothing answers. This computer has probably lost its network.' : late ? `The last check was ${ago(data.watched)}.` : '';
  $('totals').innerHTML = `<span><b>${shown.length}</b> devices</span><span><i class="up"></i><b>${count('up')}</b> answer</span>` + (count('warn') ? `<span><i class="warn"></i><b>${count('warn')}</b> partly</span>` : '') + (count('down') ? `<span><i class="down"></i><b>${count('down')}</b> silent</span>` : '') +
    (data.scanning ? `<span>Scanning, ${Math.round(100 * data.scanning[0] / Math.max(1, data.scanning[1]))} %</span>` : '');
  $('rescan').disabled = !data.editable || Boolean(data.scanning); $('rescan').hidden = !data.editable;
  // Draw again only when something visible has changed, so that nothing jumps under the pointer.
  const key = JSON.stringify([data.gateway, shown]);
  if (key !== drawn && !fingers.size) {
    const first = !drawn, focus = document.activeElement?.closest?.('.dev')?.dataset.id, before = `${size.w} ${size.h}`;
    draw(); drawn = key;
    if (first || (!view.touched && before !== `${size.w} ${size.h}`)) fit();
    if (focus) map.querySelector(`[data-id="${focus}"]`)?.focus({ preventScroll: true });
    if (!$('side').contains(document.activeElement)) details();
  }
}
css = still ? JSON.parse($('snap-css').textContent) : await (await fetch('map.css')).text();
await load();
if (still) {
  $('orrery').remove();
  $('totals').insertAdjacentHTML('beforeend', `<span>Snapshot of ${esc(new Date(data.now * 1000).toLocaleString())}</span>`);
} else {
  setInterval(() => { if (!document.hidden) load(); }, 10000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
}
