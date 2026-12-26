import { Background, ControlButton, Controls, Handle, MiniMap, Position, ReactFlow, useReactFlow, useViewport, type Edge, type EdgeProps, type Node, type NodeProps } from '@xyflow/react';
import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { ART, COLOR } from './art';
import { Art, Badges, Light } from './bits';
import { download } from './api';
import { LIGHT, what } from './format';
import { layout, path, road, type Mode, type Plan } from './layout';
import type { Device } from './types';
import styles from './art.css?inline';

type DeviceNode = Node<{ device: Device; dim: boolean; open: boolean }, 'device'>;
type BoxNode = Node<{ title: string; count: number; troubles: number }, 'box'>;

const Ends = () => <><Handle type="target" position={Position.Top} isConnectable={false} /><Handle type="source" position={Position.Bottom} isConnectable={false} /></>;

const DeviceCard = memo(({ data: { device: d, dim, open } }: NodeProps<DeviceNode>) => (
  <div className={`device ${LIGHT[d.status]} ${dim ? 'dim' : ''} ${open ? 'open' : ''}`} style={{ ['--k' as string]: COLOR[d.kind] ?? COLOR.generic }}>
    <Ends />
    <div className="flags"><Badges d={d} /></div>
    <Art kind={d.kind} />
    <strong title={d.name}><Light status={d.status} />{d.name}</strong>
    <code>{d.ip ?? 'no address'}</code>
    <small title={what(d) || d.category}>{d.parent_port ? `${d.parent_port} · ` : ''}{what(d) || d.category}</small>
  </div>
));

const Box = memo(({ data }: NodeProps<BoxNode>) => (
  <div className="box"><Ends /><strong title={data.title}>{data.title}</strong><small>{data.count} device{data.count === 1 ? '' : 's'}{data.troubles ? `, ${data.troubles} with a problem` : ''}</small></div>
));

const Road = memo(({ data }: EdgeProps<Edge<{ d: string }>>) => <path className="react-flow__edge-path" fill="none" d={data?.d} />);

const TYPES = { device: DeviceCard, box: Box };
const ROADS = { road: Road };
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** The map as a picture that any browser and drawing program opens. */
function picture(plan: Plan): string {
  const lines = plan.lines.map((l) => `<path d="${road(l.points)}" fill="none" stroke="#3d5a8a" stroke-width="2.5"${l.assumed ? ' stroke-dasharray="6 7"' : ''}/>`);
  const boxes = plan.boxes.map((b) => `<rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="16" fill="#0f1828" stroke="#263855"/><text x="${b.x + 18}" y="${b.y + 24}" font-size="15" font-weight="600">${esc(short(b.title, 40))}</text>`);
  const cards = plan.cards.map(({ device: d, x, y, w, h }) => `<g class="${LIGHT[d.status]}" style="--k:${COLOR[d.kind] ?? COLOR.generic}" transform="translate(${x} ${y})"><rect width="${w}" height="${h}" rx="12" fill="#142036" stroke="${d.status === 'down' ? '#ff5370' : d.status === 'warn' ? '#fbbf24' : '#2a3d5e'}" stroke-width="1.5"/><svg x="18" y="12" width="148" height="64" viewBox="0 0 148 64">${ART[d.kind] ?? ART.generic}</svg><text x="${w / 2}" y="94" text-anchor="middle" font-size="13" font-weight="600">${esc(short(d.name, 24))}</text><text x="${w / 2}" y="111" text-anchor="middle" font-size="11" fill="#9db0cc">${esc(d.ip ?? '')}</text><text x="${w / 2}" y="127" text-anchor="middle" font-size="10.5" fill="#9db0cc">${esc(short(what(d) || d.category, 30))}</text></g>`);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-30 -30 ${plan.w + 60} ${plan.h + 60}" font-family="system-ui, sans-serif" fill="#e6edf7"><style>${styles}</style><rect x="-30" y="-30" width="100%" height="100%" fill="#0a0f1a"/>${lines.join('')}${boxes.join('')}${cards.join('')}</svg>`;
}

const MARGIN = 44;

/** Shows everything when the arrangement or the window changes, and an overview once somebody has zoomed in. */
function View({ plan, room }: { plan: Plan; room: { w: number; h: number } }) {
  const { fitBounds } = useReactFlow(), { zoom } = useViewport();
  const { w, h } = plan, all = () => fitBounds({ x: -MARGIN, y: -MARGIN, width: w + MARGIN * 2, height: h + MARGIN * 2 }, { padding: 0, duration: 200 });
  useEffect(() => { const t = setTimeout(all, 40); return () => clearTimeout(t); }, [w, h, room]); // eslint-disable-line
  const whole = Math.min(room.w / (w + MARGIN * 2), room.h / (h + MARGIN * 2));
  return (
    <>
      <Controls showInteractive={false} showFitView={false}><ControlButton title="Show everything" aria-label="Show everything" onClick={all}><svg viewBox="0 0 16 16"><path d="M2 6V2h4M10 2h4v4M14 10v4h-4M6 14H2v-4" fill="none" stroke="currentColor" strokeWidth="1.8" /></svg></ControlButton></Controls>
      {zoom > whole * 1.25 && <MiniMap pannable zoomable ariaLabel="Overview" nodeColor={(n) => (n.type === 'box' ? '#16223a' : { down: '#ff5370', warn: '#fbbf24' }[(n.data as { device: Device }).device.status as string] ?? '#4c6694')} maskColor="#0a0f1acc" />}
    </>
  );
}

export default function MapView({ devices, gateway, chosen, found, choose }: { devices: Device[]; gateway: string | null; chosen: number | null; found: Set<number> | null; choose(id: number | null): void }) {
  const frame = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<Mode>('links');
  const [room, setRoom] = useState({ w: 1400, h: 800 });
  useEffect(() => {
    const watch = new ResizeObserver(([e]) => e && setRoom((old) => {
      const w = Math.round(e.contentRect.width / 80) * 80 || 80, h = Math.round(e.contentRect.height / 80) * 80 || 80;
      return old.w === w && old.h === h ? old : { w, h };
    }));
    watch.observe(frame.current!);
    return () => watch.disconnect();
  }, []);
  // The places change only when something moves, not each minute when a time changes.
  const shape = devices.map((d) => [d.id, d.parent, d.network, d.kind, d.ip].join()).join(';');
  const places = useMemo(() => layout(devices, gateway, mode, room), [shape, gateway, mode, room]); // eslint-disable-line
  const plan = useMemo(() => {
    const now = new Map(devices.map((d) => [d.id, d]));
    return { ...places, cards: places.cards.map((c) => ({ ...c, device: now.get(c.device.id) ?? c.device })) };
  }, [places, devices]);
  const way = useMemo(() => path(devices, chosen), [devices, chosen]);
  const nodes = useMemo<(DeviceNode | BoxNode)[]>(() => [
    ...plan.boxes.map((b): BoxNode => ({ id: b.id, type: 'box', position: { x: b.x, y: b.y }, width: b.w, height: b.h, focusable: false, selectable: false, zIndex: 0, data: { title: b.title, count: b.count, troubles: b.troubles } })),
    ...plan.cards.map((c): DeviceNode => ({ id: c.id, type: 'device', position: { x: c.x, y: c.y }, width: c.w, height: c.h, zIndex: 1, ariaLabel: `${c.device.name}, ${c.device.category}, ${c.device.ip ?? 'no address'}`,
      data: { device: c.device, dim: !!found && !found.has(c.device.id), open: c.device.id === chosen } })),
  ], [plan, found, chosen]);
  const edges = useMemo<Edge[]>(() => {
    const state = new Map(plan.cards.map((c) => [c.id, c.device.status]));
    // An end device stands in the box of its parent, so the line leads to that box.
    const last = devices.find((d) => d.id === chosen), leaf = last && !plan.lines.some((l) => l.to === `d${last.id}`) ? `b${last.parent}` : '';
    return plan.lines.map((l) => {
      const on = way.has(l.from) && (way.has(l.to) || leaf === l.to);
      return { id: `${l.from}-${l.to}`, source: l.from, target: l.to, type: 'road', data: { d: road(l.points) }, focusable: false, selectable: false, zIndex: on ? 1 : 0,
        className: `${l.assumed ? 'assumed' : ''} ${on ? 'on' : ''} ${state.get(l.to) === 'down' ? 'cut' : ''}` };
    });
  }, [plan, way, devices, chosen]);
  const pick = (id: string) => choose(id.startsWith('d') ? Number(id.slice(1)) : null);
  return (
    <div className="map" ref={frame} onKeyDown={(e) => {
      const node = (e.target as HTMLElement).closest?.('.react-flow__node');
      if (node && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); pick(node.getAttribute('data-id') ?? ''); }
    }}>
      <ReactFlow nodes={nodes} edges={edges} nodeTypes={TYPES} edgeTypes={ROADS} nodesDraggable={false} nodesConnectable={false} edgesFocusable={false} minZoom={0.08} maxZoom={2.5} onNodeClick={(_, n) => pick(n.id)} onPaneClick={() => choose(null)}
        className="dark" onlyRenderVisibleElements>
        <Background gap={28} color="#1b2942" />
        <View plan={plan} room={room} />
      </ReactFlow>
      <div className="mapTools">
        <div className="pair" role="group" aria-label="Arrange by">
          <button type="button" aria-pressed={mode === 'links'} onClick={() => setMode('links')}>Connections</button>
          <button type="button" aria-pressed={mode === 'networks'} onClick={() => setMode('networks')}>Networks</button>
        </div>
        <button type="button" onClick={() => download('network-atlas.svg', 'image/svg+xml', picture(plan))}>Save picture</button>
      </div>
      {mode === 'links' && plan.lines.some((l) => l.assumed) && <p className="legend"><span /> dashed: connected somewhere below, the port is not known</p>}
    </div>
  );
}
