import { useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react';
import { send, useAtlas } from './api';
import Detail from './Detail';
import Events from './Events';
import { ago, matches, RANDOM } from './format';
import Inventory from './Inventory';
import MapView from './MapView';
import TrafficView from './TrafficView';

const VIEWS = [['map', 'Map'], ['devices', 'Devices'], ['events', 'Events'], ['traffic', 'Traffic']] as const;
type View = (typeof VIEWS)[number][0];
// In a frame without an address of its own (the demo on a website) a link to #devices would leave the page.
const FRAMED = location.protocol === 'about:';
const ICON = document.querySelector<HTMLLinkElement>('link[rel=icon]')?.href; // a saved page carries it inside
const fromAddress = (): View => VIEWS.find(([v]) => `#${v}` === location.hash)?.[0] ?? 'map';

export default function App() {
  const { atlas, lost, load } = useAtlas();
  const [view, setView] = useState<View>(fromAddress);
  const [chosen, setChosen] = useState<number | null>(null);
  const [search, setSearch] = useState('');
  const [troubles, setTroubles] = useState(false);
  const [hidden, setHidden] = useState(false);
  const [note, setNote] = useState<{ text: string; bad: boolean } | null>(null);
  const words = useDeferredValue(search).toLowerCase().split(/\s+/).filter(Boolean).join(' ');

  useEffect(() => { const go = () => setView(fromAddress()); addEventListener('hashchange', go); return () => removeEventListener('hashchange', go); }, []);
  useEffect(() => { if (!note) return; const t = setTimeout(() => setNote(null), note.bad ? 8000 : 3500); return () => clearTimeout(t); }, [note]);
  useEffect(() => {
    // Esc closes the details first. Only when nothing is open does the key go on to a page around this one.
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && chosen !== null && !(e.target as HTMLElement).closest?.('input,textarea,select')) { e.preventDefault(); setChosen(null); }
      if (e.key === '/' && !(e.target as HTMLElement).closest?.('input,textarea,select')) { e.preventDefault(); document.getElementById('search')?.focus(); }
    };
    document.addEventListener('keydown', key);
    return () => document.removeEventListener('keydown', key);
  }, [chosen]);
  const go = (v: View) => { if (FRAMED) setView(v); else location.hash = v; };
  const act = useCallback((work: Promise<void>, done?: string) => { work.then(() => { if (done) setNote({ text: done, bad: false }); load(); }).catch((e: Error) => setNote({ text: e.message, bad: true })); }, [load]);

  const devices = useMemo(() => (atlas?.devices ?? []).filter((d) => hidden || !d.hidden), [atlas, hidden]);
  const shown = useMemo(() => devices.filter((d) => matches(d, words ? words.split(' ') : []) && (!troubles || d.status === 'down' || d.status === 'warn')), [devices, words, troubles]);
  const found = useMemo(() => (words || troubles ? new Set(shown.map((d) => d.id)) : null), [shown, words, troubles]);
  if (!atlas) return <p className="empty">{lost ? 'The server does not answer.' : 'Loading…'}</p>;

  const count = (test: (d: (typeof devices)[number]) => boolean) => devices.filter(test).length;
  const down = count((d) => d.status === 'down'), partly = count((d) => d.status === 'warn'), strangers = count((d) => !d.known), random = count((d) => d.is_randomized_mac);
  const device = atlas.devices.find((d) => d.id === chosen), p = atlas.scanning;
  const hiddenOnes = atlas.devices.filter((d) => d.hidden).length;
  return (
    <>
      <header>
        <h1><img src={ICON} alt="" width="26" height="26" />Network Atlas</h1>
        <nav aria-label="Views">{VIEWS.map(([v, title]) => <a key={v} href={`#${v}`} onClick={(e) => { e.preventDefault(); go(v); }} aria-current={view === v ? 'page' : undefined}>{title}{v === 'events' && strangers > 0 && <span className="count" title={`${strangers} unknown`}>{strangers}</span>}</a>)}</nav>
        <div className="totals" aria-live="polite">
          <span><i className="light up" /><b>{count((d) => d.status === 'up' || d.status === 'new')}</b> online</span>
          {partly > 0 && <span><i className="light warn" /><b>{partly}</b> partly</span>}
          <span><i className="light down" /><b>{down}</b> offline</span>
          {random > 0 && <button type="button" className="link" title="Show devices that make up their hardware address" onClick={() => { setSearch(RANDOM); go('devices'); }}><b>{random}</b> random MAC</button>}
        </div>
        <input id="search" type="search" placeholder="Name, address, port, maker… ( / )" aria-label="Search devices" value={search} onChange={(e) => setSearch(e.target.value)} />
        <button type="button" aria-pressed={troubles} onClick={() => setTroubles(!troubles)}>Problems only</button>
        {hiddenOnes > 0 && <button type="button" aria-pressed={hidden} onClick={() => setHidden(!hidden)}>Hidden devices ({hiddenOnes})</button>}
        {atlas.editable && <button type="button" className="main" disabled={!!p} onClick={() => act(send('POST', 'api/scan'), 'The scan begins.')}>{p ? 'Scanning…' : 'Scan now'}</button>}
      </header>
      {p && <div className="progress" role="status"><span>Step {p.stage} of {p.of}: {p.text}{p.total ? ` (${p.done} of ${p.total})` : ''}</span><progress max={p.total || undefined} value={p.total ? p.done : undefined} aria-label={p.text} /></div>}
      {(lost || atlas.blind) && <p className="banner" role="alert">{lost ? 'The connection to Network Atlas is lost. What you see is the last known state.' : 'This computer reaches nothing at the moment, so it may be the one that is disconnected. The states are frozen.'}</p>}
      <main className={device ? 'withDetail' : ''}>
        {view === 'map' && (atlas.devices.length ? <MapView devices={devices} gateway={atlas.gateway} chosen={chosen} found={found} choose={setChosen} /> : <p className="empty">The first scan is running. Devices appear here in a few seconds.</p>)}
        {view === 'devices' && <Inventory devices={shown} all={devices} now={atlas.now} chosen={chosen} choose={setChosen} />}
        {view === 'events' && <Events atlas={atlas} choose={setChosen} act={act} />}
        {view === 'traffic' && <TrafficView devices={devices} found={found} tick={atlas.watched} choose={setChosen} />}
        {device && <Detail d={device} atlas={atlas} choose={setChosen} act={act} />}
      </main>
      <footer>{atlas.demo ? 'Made-up or saved data' : `Checked ${ago(atlas.watched, atlas.now)}, scanned ${ago(atlas.scanned, atlas.now)}`}{atlas.networks.length ? `. ${atlas.networks.join(', ')}` : ''}<span>Network Atlas {atlas.version}</span></footer>
      {note && <p className={`note ${note.bad ? 'bad' : ''}`} role={note.bad ? 'alert' : 'status'}>{note.text}</p>}
    </>
  );
}
