import { useMemo, useState } from 'react';
import { SNAPSHOT, download } from './api';
import { Badges, Confidence, Copy, Light } from './bits';
import { ago, order, RANDOM, STATUS, what } from './format';
import type { Device } from './types';

type Column = [key: string, title: string, sort: (d: Device) => string | number];
const COLUMNS: Column[] = [
  ['name', 'Device', (d) => d.name.toLowerCase()], ['ip', 'IP address', (d) => order(d.ip)], ['mac', 'MAC address', (d) => d.mac ?? '~'], ['category', 'Category', (d) => d.category], ['what', 'Brand and model', (d) => what(d).toLowerCase() || '~'],
  ['os', 'System', (d) => d.os.toLowerCase() || '~'], ['confidence', 'Sure', (d) => -d.confidence], ['parent', 'Connected to', () => 0], ['seen', 'Last seen', (d) => -d.last_seen],
];
const ALERT_ORDER = ['down', 'warn', 'new', 'up', 'off'];

export default function Inventory({ devices, all, now, chosen, choose }: { devices: Device[]; all: Device[]; now: number; chosen: number | null; choose(id: number): void }) {
  const [category, setCategory] = useState('');
  const [state, setState] = useState('');
  const [network, setNetwork] = useState('');
  const [sort, setSort] = useState<[string, 1 | -1]>(['ip', 1]);
  const names = useMemo(() => new Map(all.map((d) => [d.id, d.name])), [all]);
  const options = (pick: (d: Device) => string | null) => [...new Set(all.map(pick))].filter((v): v is string => !!v).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const rows = useMemo(() => {
    const value = sort[0] === 'parent' ? (d: Device) => names.get(d.parent ?? -1)?.toLowerCase() ?? '~' : sort[0] === 'state' ? (d: Device) => ALERT_ORDER.indexOf(d.status) : COLUMNS.find((c) => c[0] === sort[0])![2];
    return devices.filter((d) => (!category || d.category === category) && (!network || d.network === network) && (!state || (state === 'new' ? !d.known : state === 'random' ? d.is_randomized_mac : state === 'watched' ? d.critical : STATUS[d.status] === state)))
      .map((d) => [value(d), d] as const).sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : order(x.ip) - order(y.ip)) * sort[1]).map(([, d]) => d);
  }, [devices, category, network, state, sort, names]);
  const turn = (key: string) => setSort(([k, way]) => [key, k === key ? (way === 1 ? -1 : 1) : 1]);
  const head = (key: string, title: string) => (
    <th key={key} aria-sort={sort[0] === key ? (sort[1] === 1 ? 'ascending' : 'descending') : 'none'}><button type="button" onClick={() => turn(key)}>{title}<span aria-hidden="true">{sort[0] === key ? (sort[1] === 1 ? ' ▲' : ' ▼') : ''}</span></button></th>
  );
  return (
    <section className="page inventory">
      <div className="bar">
        <label>Category<select value={category} onChange={(e) => setCategory(e.target.value)}><option value="">All</option>{options((d) => d.category).map((c) => <option key={c}>{c}</option>)}</select></label>
        <label>Status<select value={state} onChange={(e) => setState(e.target.value)}><option value="">All</option>{options((d) => STATUS[d.status] ?? null).map((c) => <option key={c}>{c}</option>)}<option value="new">New</option><option value="random">{RANDOM}</option><option value="watched">On the watchlist</option></select></label>
        <label>Network<select value={network} onChange={(e) => setNetwork(e.target.value)}><option value="">All</option>{options((d) => d.network).map((c) => <option key={c}>{c}</option>)}</select></label>
        <output>{rows.length} of {all.length} devices</output>
        {SNAPSHOT ? <button type="button" onClick={() => download('network-atlas.json', 'application/json', JSON.stringify(rows, null, 1))}>Export JSON</button> : <><a className="button" href="api/export.csv" download>Export CSV</a><a className="button" href="api/export.json" download>Export JSON</a><a className="button" href="api/orrery.json" download title="A file for the Network Orrery of the Vector Visualizer">Orrery file</a></>}
      </div>
      <div className="scroll">
        <table>
          <thead><tr>{head('state', 'Status')}{COLUMNS.map(([key, title]) => head(key, title))}</tr></thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.id} className={d.id === chosen ? 'open' : ''} onClick={() => !getSelection()?.toString() && choose(d.id)}>
                <td><Light status={d.status} />{STATUS[d.status]}</td>
                <td className="who"><Copy text={d.name} what="name"><button type="button" className="link" onClick={(e) => { e.stopPropagation(); choose(d.id); }}>{d.name}</button></Copy><Badges d={d} /></td>
                <td>{d.ip ? <Copy text={d.ip} what="IP address" /> : '–'}</td>
                <td>{d.mac ? <Copy text={d.mac} what="MAC address" /> : <span className="soft" title="This device is behind a router. Its hardware address is not visible from here.">not visible</span>}</td>
                <td>{d.category}</td><td>{what(d) || '–'}</td><td>{d.os || '–'}</td><td><Confidence value={d.confidence} /></td>
                <td>{names.get(d.parent ?? -1) ?? '–'}{d.parent_port ? <small> {d.parent_port}</small> : null}</td><td>{ago(d.last_seen, now)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && <p className="empty">No device matches. Change the search or the filters.</p>}
      </div>
    </section>
  );
}
