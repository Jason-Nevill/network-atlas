import type { Device } from './types';

/** Where everything stands on the map: the gateway on top, below it what is connected to it, and the end devices of each in one box. */
export const CARD = { w: 184, h: 138, gap: 14 };
const PAD = 18, HEAD = 50, DROP = 64, APART = 34;

export interface Spot { id: string; x: number; y: number; w: number; h: number }
export interface CardSpot extends Spot { device: Device }
export interface BoxSpot extends Spot { title: string; count: number; troubles: number }
export interface Line { from: string; to: string; label: string; device?: Device; assumed: boolean; points: [number, number][] }
export interface Plan { cards: CardSpot[]; boxes: BoxSpot[]; lines: Line[]; w: number; h: number }
export type Mode = 'links' | 'networks';

interface Block { w: number; h: number; top: string; anchor: number; label: string; assumed: boolean; device?: Device; draw(x: number, y: number, plan: Plan): void }

const BRANCH = new Set(['switch', 'ap', 'router', 'firewall']);
const RANK = ['firewall', 'router', 'switch', 'ap', 'hypervisor', 'nas', 'backup', 'server'];
const rank = (d: Device) => (RANK.indexOf(d.kind) + 1 || RANK.length + 1);
const byIp = (a: Device, b: Device) => (a.ip || '~').localeCompare(b.ip || '~', undefined, { numeric: true });

/** Fills rows up to a width, like words in a paragraph. */
export function pack<T extends { w: number; h: number }>(items: T[], limit: number, gap: number) {
  const rows: { items: T[]; w: number; h: number }[] = [];
  for (const item of items) {
    const row = rows.at(-1);
    if (row && row.w + gap + item.w <= limit) { row.items.push(item); row.w += gap + item.w; row.h = Math.max(row.h, item.h); } else rows.push({ items: [item], w: item.w, h: item.h });
  }
  const w = Math.max(0, ...rows.map((r) => r.w)), h = rows.reduce((n, r) => n + r.h + gap, -gap);
  const spots: { item: T; x: number; y: number }[] = [];
  let y = 0;
  for (const row of rows) {
    let x = (w - row.w) / 2;
    for (const item of row.items) { spots.push({ item, x, y }); x += item.w + gap; }
    y += row.h + gap;
  }
  return { spots, w, h: Math.max(0, h) };
}

function box(key: string, title: string, devices: Device[], shape: number, assumed: boolean): Block {
  const cards = [...devices].sort((a, b) => rank(a) - rank(b) || byIp(a, b)).map((device) => ({ device, w: CARD.w, h: CARD.h }));
  const wide = Math.ceil(Math.sqrt(cards.length * shape));
  const inside = pack(cards, wide * (CARD.w + CARD.gap), CARD.gap);
  const w = Math.max(inside.w, 200) + PAD * 2, h = inside.h + HEAD + PAD;
  return {
    w, h, top: key, anchor: w / 2, label: '', assumed,
    draw(x, y, plan) {
      plan.boxes.push({ id: key, x, y, w, h, title, count: devices.length, troubles: devices.filter((d) => d.status === 'down' || d.status === 'warn').length });
      // Rows start at the left here: a half-filled last row in the middle looks like a mistake.
      const perRow = Math.max(1, Math.floor((inside.w + CARD.gap) / (CARD.w + CARD.gap)));
      cards.forEach(({ device }, i) => plan.cards.push({ id: `d${device.id}`, device, x: x + PAD + (i % perRow) * (CARD.w + CARD.gap), y: y + HEAD + Math.floor(i / perRow) * (CARD.h + CARD.gap), w: CARD.w, h: CARD.h }));
    },
  };
}

function groupBy<T>(items: T[], key: (item: T) => string) {
  const map = new Map<string, T[]>();
  for (const item of items) map.set(key(item), [...(map.get(key(item)) || []), item]);
  return [...map].sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }));
}

function arrange(devices: Device[], gateway: string | null, mode: Mode, shape: number, lane: number): Plan {
  const here = new Map(devices.map((d) => [d.id, d]));
  const root = devices.find((d) => d.ip && d.ip === gateway) || devices.find((d) => d.kind === 'firewall' || d.kind === 'router');
  const parentOf = (d: Device) => {
    for (let up = d.parent, steps = 0; up !== null && steps < 50; up = here.get(up)?.parent ?? null, steps++) if (up === d.id) return undefined; // a circle
    return d.parent === null ? undefined : here.get(d.parent);
  };
  const kids = new Map<number, Device[]>(), loose: Device[] = [];
  for (const d of devices) {
    if (d === root) continue;
    const parent = mode === 'links' ? parentOf(d) : undefined;
    if (parent) kids.set(parent.id, [...(kids.get(parent.id) || []), d]); else loose.push(d);
  }
  const branches = (list: Device[]) => list.filter((d) => mode === 'links' && ((kids.get(d.id)?.length || 0) > 0 || BRANCH.has(d.kind)));

  function tree(head: Device | null, list: Device[], free: Device[], label: string, assumed: boolean, limit: number): Block {
    const parts: Block[] = [];
    const ends = (of: Device[]) => of.filter((d) => !branches(of).includes(d));
    const own = ends(list);
    // Switches and access points without known devices of their own come first: network gear stands above end devices.
    const alone = (d: Device) => !kids.get(d.id)?.length;
    const hang = (only: (d: Device) => boolean) => {
      for (const [from, unsure] of [[list, false], [free, true]] as const) for (const d of branches(from).filter(only)) parts.push(tree(d, kids.get(d.id) || [], [], d.parent_port, unsure, 0));
    };
    hang(alone);
    if (own.length && head) parts.push(box(`b${head.id}`, mode === 'links' ? `On ${head.name}` : '', own, lane, false));
    for (const [net, some] of groupBy(ends(free), (d) => d.network || 'Address not known')) parts.push(box(`n${net}`, net, some, lane, true));
    hang((d) => !alone(d));
    const area = parts.reduce((n, p) => n + (p.w + 30) * (p.h + DROP), 0);
    const below = pack(parts, Math.max(limit || Math.sqrt(area * 2.2), ...parts.map((p) => p.w)), APART);
    const w = Math.max(below.w, head ? CARD.w : 0), top = head ? CARD.h + (parts.length ? DROP : 0) : 0;
    return {
      w, h: top + below.h, top: head ? `d${head.id}` : '', anchor: w / 2, label, assumed, device: head || undefined,
      draw(x, y, plan) {
        if (head) plan.cards.push({ id: `d${head.id}`, device: head, x: x + (w - CARD.w) / 2, y, w: CARD.w, h: CARD.h });
        const left = x + (w - below.w) / 2, rows: (typeof below.spots)[] = [];
        for (const spot of below.spots) {
          if (rows.at(-1)?.[0]?.y === spot.y) rows.at(-1)!.push(spot); else rows.push([spot]);
          spot.item.draw(left + spot.x, y + top + spot.y, plan);
          if (!head) continue;
          // The line never runs behind a box: past every row above it takes the gap that is least out of the way.
          const goal = left + spot.x + spot.item.anchor, end = y + top + spot.y;
          let at = x + w / 2;
          const points: [number, number][] = [[at, y + CARD.h]];
          for (const row of rows) {
            const bus = y + top + row[0]!.y - APART / 2;
            points.push([at, bus]);
            if (row === rows.at(-1)) { points.push([goal, bus]); break; }
            const gaps = [left + row[0]!.x - APART / 2, ...row.map((s) => left + s.x + s.item.w + APART / 2)];
            const cost = (g: number) => Math.abs(g - at) + Math.abs(g - goal);
            at = gaps.reduce((best, g) => (cost(g) < cost(best) ? g : best));
            points.push([at, bus]);
          }
          points.push([goal, end]);
          plan.lines.push({ from: `d${head.id}`, to: spot.item.top, label: spot.item.label, device: spot.item.device, assumed: spot.item.assumed, points });
        }
      },
    };
  }
  const plan: Plan = { cards: [], boxes: [], lines: [], w: 0, h: 0 };
  const all = tree(root || null, root ? kids.get(root.id) || [] : [], loose, '', false, shape);
  all.draw(0, 0, plan);
  return { ...plan, w: all.w, h: all.h };
}

/** Tries several shapes and takes the one that can be shown largest in the room there is. */
export function layout(devices: Device[], gateway: string | null, mode: Mode, room: { w: number; h: number }): Plan {
  let best: Plan | null = null, size = 0;
  const total = Math.sqrt(devices.length + 4) * (CARD.w + CARD.gap);
  for (const lane of [1, 1.8, 3.2, 6]) for (const wide of [1, 1.5, 2.2, 3.2, 5]) {
    const plan = arrange(devices, gateway, mode, total * wide, lane);
    const scale = Math.min(room.w / plan.w, room.h / plan.h);
    if (!best || scale > size * 1.02) { best = plan; size = scale; }
  }
  return best!;
}

/** The devices on the way to the gateway. */
export function path(devices: Device[], id: number | null): Set<string> {
  const here = new Map(devices.map((d) => [d.id, d])), found = new Set<string>();
  for (let d = id === null ? undefined : here.get(id); d && !found.has(`d${d.id}`); d = d.parent === null ? undefined : here.get(d.parent)) found.add(`d${d.id}`);
  return found;
}

/** The line as an SVG path with round corners. */
export function road(points: [number, number][], round = 12): string {
  const p = points.filter((q, i) => !i || q[0] !== points[i - 1]![0] || q[1] !== points[i - 1]![1]);
  let d = `M${p[0]![0]} ${p[0]![1]}`;
  for (let i = 1; i < p.length - 1; i++) {
    const [ax, ay] = p[i - 1]!, [bx, by] = p[i]!, [cx, cy] = p[i + 1]!;
    const before = Math.hypot(bx - ax, by - ay), after = Math.hypot(cx - bx, cy - by), r = Math.min(round, before / 2, after / 2);
    d += `L${bx - ((bx - ax) / before) * r} ${by - ((by - ay) / before) * r}Q${bx} ${by} ${bx + ((cx - bx) / after) * r} ${by + ((cy - by) / after) * r}`;
  }
  const last = p.at(-1)!;
  return `${d}L${last[0]} ${last[1]}`;
}
