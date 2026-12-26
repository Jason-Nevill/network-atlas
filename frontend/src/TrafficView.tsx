import { useMemo, useState } from 'react';
import { SNAPSHOT, useTraffic } from './api';
import { rate } from './format';
import type { Device, Flow } from './types';

const SOURCE: Record<string, string> = { snmp: 'SNMP', guest: 'Proxmox', local: 'this computer', flow: 'NetFlow' };

/** In above the line, out below it. Both have the same scale. */
export function Course({ flow, hours, tall = 46 }: { flow: Flow; hours: number; tall?: number }) {
  const [at, setAt] = useState<number | null>(null);
  const n = flow.course.length, top = Math.max(1, ...flow.course.flatMap((c) => c ?? [])), half = tall / 2;
  const area = (part: 0 | 1) => {
    let d = '';
    flow.course.forEach((c, i) => { if (c) { const h = (c[part] / top) * (half - 2); d += part ? `M${i} ${half + 1}h1v${h}h-1z` : `M${i} ${half - 1}h1v${-h}h-1z`; } });
    return d;
  };
  const now = at === null ? null : flow.course[at];
  return (
    <span className="course" onPointerLeave={() => setAt(null)} onPointerMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); setAt(Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - b.left) / b.width) * n)))); }}>
      <svg viewBox={`0 0 ${n} ${tall}`} preserveAspectRatio="none" height={tall} role="img" aria-label={`Traffic of ${flow.name}, highest ${rate(top)}`}>
        <path className="in" d={area(0)} /><path className="out" d={area(1)} /><path className="zero" d={`M0 ${half}h${n}`} />{at !== null && <path className="cursor" d={`M${at + 0.5} 0v${tall}`} />}
      </svg>
      {at !== null && <span className="tip">{Math.round(((n - at) * hours * 60) / n)} min ago: {now ? `${rate(now[0])} in, ${rate(now[1])} out` : 'no reading'}</span>}
    </span>
  );
}

export default function TrafficView({ devices, found, tick, choose }: { devices: Device[]; found: Set<number> | null; tick: number | null; choose(id: number): void }) {
  const [hours, setHours] = useState(24);
  const flows = useTraffic(hours, tick);
  const here = useMemo(() => new Map(devices.map((d) => [d.id, d])), [devices]);
  const rows = (flows ?? []).filter((f) => here.has(f.device) && (!found || found.has(f.device)));
  return (
    <section className="page">
      <div className="bar">
        <h2>Traffic</h2>
        {!SNAPSHOT && <div className="pair" role="group" aria-label="Period">{[[1, '1 hour'], [24, '24 hours'], [168, '7 days']].map(([h, t]) => <button key={h} type="button" aria-pressed={hours === h} onClick={() => setHours(h as number)}>{t}</button>)}</div>}
        <span className="key"><i className="in" /> in <i className="out" /> out</span>
      </div>
      {rows.length ? (
        <div className="scroll"><table className="traffic">
          <thead><tr><th>Device</th><th>Interface</th><th>In now</th><th>Out now</th><th>Load</th><th>Course</th></tr></thead>
          <tbody>{rows.map((f) => {
            const load = f.speed && f.rx !== null ? Math.max(f.rx, f.tx ?? 0) / f.speed : null;
            return (
              <tr key={f.id} onClick={() => choose(f.device)}>
                <td><button type="button" className="link" onClick={(e) => { e.stopPropagation(); choose(f.device); }}>{here.get(f.device)!.name}</button></td>
                <td>{f.name}<small> {SOURCE[f.source] ?? f.source}{f.up ? '' : ', not connected'}</small></td><td className="num">{rate(f.rx)}</td><td className="num">{rate(f.tx)}</td>
                <td className="num" title={f.speed ? `of ${rate(f.speed)}` : 'The speed of this interface is not known'}>{load === null ? '–' : `${(load * 100).toFixed(load < 0.1 ? 1 : 0)}%`}</td><td className="wide"><Course flow={f} hours={hours} /></td>
              </tr>
            );
          })}</tbody>
        </table></div>
      ) : <p className="empty">{flows === null ? 'Loading…' : flows.length ? 'No device matches the search.' : 'No counters yet. Traffic comes from switches and routers by SNMP, from Proxmox guests, from NetFlow, and from this computer. The first values appear after two readings.'}</p>}
    </section>
  );
}
