import { useCallback, useEffect, useRef, useState } from 'react';
import type { Atlas, Flow, Progress } from './types';

// A saved page carries its data with it and asks nobody.
const saved = document.getElementById('snapshot');
export const SNAPSHOT: { atlas: Atlas; traffic: Flow[] } | null = saved ? JSON.parse(saved.textContent || 'null') : null;

async function get<T>(path: string): Promise<T> {
  const reply = await fetch(path, { cache: 'no-store' });
  if (!reply.ok) throw new Error(String(reply.status));
  return reply.json();
}

export async function send(method: string, path: string, body?: unknown): Promise<void> {
  const reply = await fetch(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) });
  if (!reply.ok) {
    const said = await reply.json().catch(() => ({}));
    throw new Error(typeof said.detail === 'string' ? said.detail : `The server answered ${reply.status}.`);
  }
}

export function useAtlas() {
  const [atlas, setAtlas] = useState<Atlas | null>(SNAPSHOT?.atlas ?? null);
  const [lost, setLost] = useState(false);
  const turn = useRef(0);
  const load = useCallback(async () => {
    if (SNAPSHOT) return;
    const mine = ++turn.current;
    try {
      const next = await get<Atlas>('api/atlas');
      if (mine === turn.current) { setAtlas(next); setLost(false); }
    } catch { setLost(true); }
  }, []);
  useEffect(() => {
    if (SNAPSHOT) return;
    load();
    const news = new EventSource('api/stream');
    let wait = 0;
    news.onmessage = (e) => {
      const { scanning } = JSON.parse(e.data) as { scanning: Progress | null };
      setAtlas((a) => a && { ...a, scanning });
      if (!wait) wait = window.setTimeout(() => { wait = 0; load(); }, 1200); // several changes, one request
    };
    news.onopen = () => load();
    news.onerror = () => setLost(true);
    const slow = window.setInterval(load, 60000);
    return () => { news.close(); clearInterval(slow); clearTimeout(wait); };
  }, [load]);
  return { atlas, lost, load };
}

export function useTraffic(hours: number, tick: number | null) {
  const [flows, setFlows] = useState<Flow[] | null>(SNAPSHOT?.traffic ?? null);
  useEffect(() => {
    if (SNAPSHOT) return;
    let on = true;
    get<Flow[]>(`api/traffic?hours=${hours}`).then((f) => on && setFlows(f)).catch(() => {});
    return () => { on = false; };
  }, [hours, tick]);
  return flows;
}

/** The clipboard needs https or localhost. On a plain address in the home network the old way still works. */
export async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const box = document.createElement('textarea');
    box.value = text;
    box.style.cssText = 'position:fixed;opacity:0';
    document.body.append(box);
    box.select();
    const done = document.execCommand('copy');
    box.remove();
    return done;
  }
}

export function download(name: string, type: string, text: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
