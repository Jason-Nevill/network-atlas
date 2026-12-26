import { describe, expect, it } from 'vitest';
import { layout, pack, path, type Mode } from './layout';
import type { Device } from './types';

const device = (id: number, more: Partial<Device> = {}): Device => ({ id, name: `d${id}`, ip: `192.0.2.${id}`, network: '192.0.2.0/24', kind: 'server', status: 'up', parent: null, parent_port: '', ...more }) as Device;
const house = [device(1, { kind: 'firewall' }), device(2, { kind: 'switch', parent: 1 }), device(3, { kind: 'ap', parent: 2, parent_port: 'port 4' }), device(4, { kind: 'phone', parent: 3 }), device(5, { kind: 'hypervisor', parent: 2 }),
  device(6, { parent: 5, network: '198.51.100.0/24' }), device(7, { network: '198.51.100.0/24' }), ...Array.from({ length: 30 }, (_, i) => device(20 + i))];
const room = { w: 1400, h: 800 };

describe.each<Mode>(['links', 'networks'])('layout: %s', (mode) => {
  const plan = layout(house, '192.0.2.1', mode, room);
  it('shows every device exactly once', () => {
    expect(plan.cards.map((c) => c.device.id).sort((a, b) => a - b)).toEqual(house.map((d) => d.id));
  });
  it('lets no two cards overlap', () => {
    for (const a of plan.cards) for (const b of plan.cards) if (a.id < b.id) expect(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y).toBe(true);
  });
  it('puts the gateway on top', () => {
    const top = plan.cards.find((c) => c.device.id === 1)!;
    expect(Math.min(...plan.cards.map((c) => c.y))).toBe(top.y);
  });
  it('runs no line through a box', () => {
    for (const { points } of plan.lines) for (let i = 1; i < points.length; i++) {
      const [ax, ay] = points[i - 1]!, [bx, by] = points[i]!;
      for (const s of [...plan.boxes, ...plan.cards]) expect(Math.max(ax, bx) <= s.x || Math.min(ax, bx) >= s.x + s.w || Math.max(ay, by) <= s.y || Math.min(ay, by) >= s.y + s.h).toBe(true);
    }
  });
  it('draws lines only between things that are there', () => {
    const ids = new Set([...plan.cards, ...plan.boxes].map((s) => s.id));
    for (const line of plan.lines) expect(ids.has(line.from) && ids.has(line.to)).toBe(true);
  });
});

it('hangs the access point under its switch, with the port', () => {
  expect(layout(house, '192.0.2.1', 'links', room).lines).toContainEqual(expect.objectContaining({ from: 'd2', to: 'd3', label: 'port 4', assumed: false }));
});

it('survives circles, missing parents, no gateway and nothing at all', () => {
  expect(layout([device(1, { parent: 2 }), device(2, { parent: 1 }), device(3, { parent: 99 })], null, 'links', room).cards).toHaveLength(3);
  expect(layout([], null, 'links', room).cards).toHaveLength(0);
});

it('packs rows', () => {
  expect(pack([{ w: 50, h: 10 }, { w: 50, h: 20 }, { w: 50, h: 10 }], 110, 10)).toMatchObject({ w: 110, h: 40 });
});

it('knows the way to the gateway', () => {
  expect([...path(house, 4)]).toEqual(['d4', 'd3', 'd2', 'd1']);
});
