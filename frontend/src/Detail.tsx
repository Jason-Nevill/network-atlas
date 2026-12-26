import { useEffect, useRef, useState } from 'react';
import { send } from './api';
import { Art, Badges, Confidence, Copy, kindLabel, Light } from './bits';
import { LABEL } from './art';
import { ago, date, rate, STATUS } from './format';
import type { Atlas, Device } from './types';

const WEB = new Set([80, 443, 3000, 5000, 8006, 8007, 8080, 8096, 8123, 8200, 8443, 9000, 9090, 32400]);
const TLS = new Set([443, 8006, 8007, 8443]);
const SOURCE: Record<string, string> = { dhcp: 'DHCP', leases: 'DHCP lease', mdns: 'mDNS', netbios: 'NetBIOS', dns: 'DNS', upnp: 'UPnP', snmp: 'SNMP', page: 'Web page', guest: 'Hypervisor', controller: 'Controller', file: 'Names file' };

function Edit({ d, atlas, act }: { d: Device; atlas: Atlas; act(work: Promise<void>, done?: string): void }) {
  const [form, setForm] = useState({ label: d.label ?? '', kind: d.user_kind ?? '', parent: d.parent_by === 'user' ? String(d.parent) : '', notes: d.notes });
  const patch = (body: object, done: string) => act(send('PATCH', `api/devices/${d.id}`, body), done);
  const [sure, setSure] = useState(false);
  return (
    <>
      <div className="buttons">
        {!d.known && <button type="button" className="main" onClick={() => patch({ known: true }, `${d.name} is known now.`)}>I know it</button>}
        <button type="button" aria-pressed={d.critical} onClick={() => patch({ critical: !d.critical }, d.critical ? 'No longer watched.' : 'Watched: you are told when it goes offline.')}>{d.critical ? 'Watched' : 'Watch'}</button>
        {d.ip && <button type="button" onClick={() => act(send('POST', `api/devices/${d.id}/scan`), 'Looking at it again.')}>Scan it</button>}
      </div>
      <details>
        <summary>Correct or describe</summary>
        <form onSubmit={(e) => { e.preventDefault(); patch({ label: form.label, kind: form.kind || null, parent: form.parent ? Number(form.parent) : null, notes: form.notes }, 'Saved.'); }}>
          <label>Your name for it<input value={form.label} maxLength={60} placeholder={d.name} onChange={(e) => setForm({ ...form, label: e.target.value })} /></label>
          <label>What it is<select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}><option value="">Recognize it automatically</option>{Object.entries(LABEL).filter(([k]) => k !== 'internet').map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label>Connected to<select value={form.parent} onChange={(e) => setForm({ ...form, parent: e.target.value })}><option value="">Find out automatically</option>{atlas.devices.filter((o) => o.id !== d.id).sort((a, b) => a.name.localeCompare(b.name)).map((o) => <option key={o.id} value={o.id}>{o.name}{o.ip ? ` (${o.ip})` : ''}</option>)}</select></label>
          <label>Notes<textarea value={form.notes} rows={3} maxLength={500} onChange={(e) => setForm({ ...form, notes: e.target.value })} /></label>
          <div className="buttons"><button className="main">Save</button>
            <button type="button" onClick={() => patch({ hidden: !d.hidden }, d.hidden ? 'Shown again.' : 'Hidden. You find it with "Hidden devices" in the list.')}>{d.hidden ? 'Show' : 'Hide'}</button>
            <button type="button" className={sure ? 'danger' : ''} onClick={() => (sure ? act(send('DELETE', `api/devices/${d.id}`), 'Removed.') : setSure(true))}>{sure ? 'Remove with its history?' : 'Remove'}</button></div>
        </form>
      </details>
    </>
  );
}

function Day({ d, now }: { d: Device; now: number }) {
  return (
    <div className="day" role="img" aria-label="Availability in the last 24 hours">
      {d.history.map((h, i) => <i key={i} className={!h ? '' : h[0] >= 0.99 ? 'up' : h[0] > 0 ? 'warn' : 'down'} title={`${date(now - (47 - i) * 1800)}: ${!h ? 'not measured' : `${Math.round(h[0] * 100)}% online${h[1] ? `, ${h[1]} ms` : ''}`}`} />)}
    </div>
  );
}

export default function Detail({ d, atlas, choose, act }: { d: Device; atlas: Atlas; choose(id: number | null): void; act(work: Promise<void>, done?: string): void }) {
  const head = useRef<HTMLHeadingElement>(null);
  useEffect(() => { head.current?.focus({ preventScroll: true }); }, [d.id]);
  const parent = atlas.devices.find((o) => o.id === d.parent), below = atlas.devices.filter((o) => o.parent === d.id), events = atlas.events.filter((e) => e.device === d.id).slice(0, 12), now = atlas.now;
  return (
    <aside aria-label="Details">
      <button type="button" className="close" aria-label="Close the details" onClick={() => choose(null)}>×</button>
      <div className={`portrait ${d.status === 'down' ? 'down' : d.status === 'off' ? 'off' : 'up'}`}><Art kind={d.kind} /></div>
      <h2 ref={head} tabIndex={-1}><Copy text={d.name} what="name">{d.name}</Copy></h2>
      <p className="stateLine"><Light status={d.status} />{STATUS[d.status]} <span className="soft">since {ago(d.changed, now)}</span> <Badges d={d} /></p>
      {atlas.editable && <Edit key={`${d.id}${d.label}${d.user_kind}${d.parent_by}${d.notes}`} d={d} atlas={atlas} act={act} />}
      <h3>What it is</h3>
      <p className="verdict"><span><b>{d.category}</b>{d.kind !== 'generic' && kindLabel(d.kind) !== d.category ? `, ${kindLabel(d.kind)}` : ''}</span> <Confidence value={d.confidence} /></p>
      <p>{d.reason}.</p>
      {d.evidence.length > 0 && <details><summary>{d.evidence.length} pieces of evidence</summary><ul className="evidence">{d.evidence.map((e, i) => <li key={i}><Confidence value={Math.round(e.weight * 100)} /><span>{e.text}<small> says {kindLabel(e.kind)}</small></span></li>)}</ul></details>}
      <dl>
        {d.ip && <><dt>IP address</dt><dd><Copy text={d.ip} what="IP address" /></dd></>}
        {d.mac && <><dt>MAC address</dt><dd><Copy text={d.mac} what="MAC address" /></dd></>}
        {d.vendor && <><dt>Maker</dt><dd>{d.vendor}</dd></>}
        {(d.brand || d.model) && <><dt>Model</dt><dd>{[d.brand, d.model].filter(Boolean).join(' ')}</dd></>}
        {d.os && <><dt>System</dt><dd>{d.os}</dd></>}
        {d.network && <><dt>Network</dt><dd>{d.network}</dd></>}
        {parent && <><dt>Connected to</dt><dd><button type="button" className="link" onClick={() => choose(parent.id)}>{parent.name}</button>{d.parent_port && ` ${d.parent_port}`}</dd></>}
        {Object.entries(d.names).map(([k, v]) => <div key={k} className="row"><dt>{SOURCE[k] ?? k} name</dt><dd>{v}</dd></div>)}
        <dt>First seen</dt><dd>{date(d.first_seen)}</dd><dt>Last seen</dt><dd>{ago(d.last_seen, now)}</dd>
        {d.ms !== null && <><dt>Response</dt><dd>{d.ms} ms</dd></>}
        {d.uptime !== null && <><dt>Online, 7 days</dt><dd>{(d.uptime * 100).toFixed(1)}%</dd></>}
      </dl>
      <h3>Last 24 hours</h3><Day d={d} now={now} />
      {d.notes && <><h3>Notes</h3><p className="notes">{d.notes}</p></>}
      {d.interfaces.length > 0 && <><h3>Traffic now</h3><ul className="short">{d.interfaces.slice(0, 30).map((c) => <li key={c.id}>{c.name}<small>{c.up ? `${rate(c.rx)} in, ${rate(c.tx)} out` : 'not connected'}</small></li>)}</ul></>}
      {d.ports.length > 0 && <><h3>Open ports</h3><ul className="ports">{d.ports.map((p) => <li key={p.port}>{WEB.has(p.port) && d.ip ? <a href={`${TLS.has(p.port) ? 'https' : 'http'}://${d.ip}:${p.port}/`} target="_blank" rel="noreferrer">{p.port}</a> : <code>{p.port}</code>}<span>{p.service || 'unknown'}{p.product && <small> {p.product}</small>}</span>
        {atlas.editable && <button type="button" title="Forget this port: it is no longer expected to be open" aria-label={`Forget port ${p.port}`} onClick={() => act(send('PATCH', `api/devices/${d.id}`, { forget_port: p.port }), `Port ${p.port} is forgotten.`)}>×</button>}</li>)}</ul></>}
      {d.services.length > 0 && <><h3>Announces</h3><p className="chips">{d.services.map((s) => <span key={s}>{s}</span>)}</p></>}
      {d.addresses.length > 1 && <><h3>Addresses so far</h3><ul className="short">{d.addresses.map((a) => <li key={a.ip + a.mac}><code>{a.ip}</code><small>{ago(a.first_seen, now)} to {ago(a.last_seen, now)}</small></li>)}</ul></>}
      {below.length > 0 && <><h3>{below.length} connected below it</h3><p className="chips">{below.map((o) => <button key={o.id} type="button" onClick={() => choose(o.id)}><Light status={o.status} />{o.name}</button>)}</p></>}
      {events.length > 0 && <><h3>History</h3><ul className="short">{events.map((e) => <li key={e.id}>{e.text}<small>{date(e.at)}</small></li>)}</ul></>}
    </aside>
  );
}
