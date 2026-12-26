import type { Device } from './types';

export const RANDOM = 'Randomized MAC';
export const STATUS: Record<string, string> = { up: 'Online', warn: 'Partly working', down: 'Offline', off: 'Switched off', new: 'Online' };
export const LIGHT: Record<string, string> = { up: 'up', new: 'up', warn: 'warn', down: 'down', off: 'off' };

export function ago(at: number | null, now: number): string {
  if (!at) return 'never';
  const s = Math.max(0, now - at);
  if (s < 90) return 'just now';
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

export const date = (at: number) => new Date(at * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export function rate(bits: number | null): string {
  if (bits === null) return '–';
  const [size, unit] = bits >= 1e9 ? [1e9, 'Gbit/s'] : bits >= 1e6 ? [1e6, 'Mbit/s'] : [1e3, 'kbit/s'];
  const n = bits / size;
  return `${n >= 100 || n === 0 ? n.toFixed(0) : n.toFixed(1)} ${unit}`;
}

/** 192.0.2.9 before 192.0.2.10 */
export const order = (ip: string | null) => (ip ? ip.split('.').reduce((n, p) => n * 256 + Number(p), 0) : Infinity);

const haystacks = new WeakMap<Device, string>();
export function matches(d: Device, words: string[]): boolean {
  if (!words.length) return true;
  let text = haystacks.get(d);
  if (!text) {
    text = [d.name, ...Object.values(d.names), d.ip, d.mac, d.vendor, d.category, d.brand, d.model, d.os, d.network, d.notes, d.is_randomized_mac ? RANDOM : '', STATUS[d.status], ...d.services,
      ...d.addresses.map((a) => a.ip), ...d.ports.flatMap((p) => [p.port, p.service, p.product])].join(' ').toLowerCase();
    haystacks.set(d, text);
  }
  return words.every((w) => text.includes(w));
}

export const what = (d: Device) => [d.brand, d.model].filter(Boolean).join(' ') || (d.is_randomized_mac ? '' : d.vendor);
