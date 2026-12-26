import { useEffect, useRef, useState, type ReactNode } from 'react';
import { copy } from './api';
import { ART, COLOR, LABEL } from './art';
import { LIGHT, STATUS } from './format';
import type { Device } from './types';

/** The drawings are fixed strings of this program. Nothing that a device says goes in here. */
export const Art = ({ kind }: { kind: string }) => (
  <svg className="art" viewBox="0 0 148 64" aria-hidden="true" style={{ ['--k' as string]: COLOR[kind] ?? COLOR.generic }} dangerouslySetInnerHTML={{ __html: ART[kind] ?? ART.generic! }} />
);

export const Light = ({ status }: { status: string }) => <i className={`light ${LIGHT[status] ?? 'off'}`} title={STATUS[status]} />;

export function Copy({ text, what, children }: { text: string; what: string; children?: ReactNode }) {
  const [done, setDone] = useState<boolean | null>(null);
  const timer = useRef(0);
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <span className="copy">
      {children ?? <code>{text}</code>}
      <button type="button" aria-label={`Copy ${what} ${text}`} title={`Copy ${what}`} className={done === null ? '' : done ? 'good' : 'bad'}
        onClick={async (e) => { e.stopPropagation(); setDone(await copy(text)); clearTimeout(timer.current); timer.current = window.setTimeout(() => setDone(null), 1500); }}>
        {done === null ? <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" /><path d="M10.5 5V3.5A1.5 1.5 0 0 0 9 2H4a1.5 1.5 0 0 0-1.5 1.5V9A1.5 1.5 0 0 0 4 10.5H5" /></svg> : done ? '✓' : '✗'}
      </button>
    </span>
  );
}

export const Badges = ({ d }: { d: Device }) => (
  <>
    {d.is_randomized_mac && <span className="badge random" title="Randomized MAC: this device makes up its hardware address, as phones do">Random MAC</span>}
    {!d.known ? <span className="badge new" title="Not confirmed as known yet">New</span> : null}
    {d.critical && <span className="badge watch" title="On the watchlist">Watched</span>}
  </>
);

export const kindLabel = (kind: string) => LABEL[kind] ?? kind;

export function Confidence({ value }: { value: number }) {
  return <span className="meter" title={`${value}% sure`}><span><span style={{ width: `${value}%` }} /></span>{value}%</span>;
}
