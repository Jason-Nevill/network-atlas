import { useState } from 'react';
import { send } from './api';
import { Light } from './bits';
import { ago, date, STATUS } from './format';
import type { Atlas } from './types';

const LEVEL: Record<string, string> = { new: 'New', bad: 'Problem', warn: 'Attention', good: 'Fine again', info: 'Change' };

export default function Events({ atlas, choose, act }: { atlas: Atlas; choose(id: number): void; act(work: Promise<void>, done?: string): void }) {
  const [level, setLevel] = useState('');
  const devices = new Map(atlas.devices.map((d) => [d.id, d]));
  const watched = atlas.devices.filter((d) => d.critical), strangers = atlas.devices.filter((d) => !d.known && !d.hidden);
  const events = atlas.events.filter((e) => !level || e.level === level);
  const { channels, topics, error } = atlas.alerts;
  const meaning: Record<string, string> = { new: 'an unknown device joins', critical: 'a watched device goes offline or comes back', state: 'any other device goes offline or comes back' };
  return (
    <section className="page columns">
      <div>
        <div className="bar"><h2>What happened</h2><label>Show<select value={level} onChange={(e) => setLevel(e.target.value)}><option value="">Everything</option>{Object.entries(LEVEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></div>
        <ol className="events">
          {events.map((e) => {
            const d = e.device === null ? undefined : devices.get(e.device);
            return <li key={e.id} className={e.level}><b>{LEVEL[e.level] ?? e.level}</b><span>{d ? <button type="button" className="link" onClick={() => choose(d.id)}>{d.name}</button> : 'Removed device'} {e.text}</span><time title={date(e.at)}>{ago(e.at, atlas.now)}</time></li>;
          })}
        </ol>
        {!events.length && <p className="empty">Nothing yet.</p>}
      </div>
      <div>
        <h2>Unknown devices</h2>
        {strangers.length ? <>
          <ul className="short">{strangers.map((d) => <li key={d.id}><Light status={d.status} /><button type="button" className="link" onClick={() => choose(d.id)}>{d.name}</button><small>{d.category}, first seen {ago(d.first_seen, atlas.now)}</small></li>)}</ul>
          {atlas.editable && <button type="button" onClick={() => act(send('POST', 'api/known'), 'All devices are known now.')}>I know them all</button>}
        </> : <p className="soft">Every device is confirmed as known.</p>}
        <h2>Watchlist</h2>
        {watched.length ? <ul className="short">{watched.map((d) => <li key={d.id}><Light status={d.status} /><button type="button" className="link" onClick={() => choose(d.id)}>{d.name}</button><small>{STATUS[d.status]} since {ago(d.changed, atlas.now)}</small></li>)}</ul> : <p className="soft">Open a device and choose "Watch" to be told when it goes offline.</p>}
        <h2>Messages</h2>
        {channels.length ? <>
          <p>Sent to <b>{channels.join(', ')}</b> when {topics.map((t) => meaning[t]).filter(Boolean).join(', or ')}.</p>
          {error && <p className="problem">The last message was not delivered ({error}).</p>}
          {atlas.editable && <button type="button" onClick={() => act(send('POST', 'api/alerts/test'), 'A test message is on its way.')}>Send a test message</button>}
        </> : <p className="soft">No channel is set up. Discord, Slack, Gotify, ntfy and any webhook work: see "Alerts" in the README.</p>}
        <h2>Scans</h2>
        <ul className="short">{atlas.scans.slice(0, 6).map((s) => <li key={s.id}>{date(s.started)}<small>{s.finished ? `${s.found} devices, ${s.new} new, ${Math.round(s.finished - s.started)} s` : 'did not finish or is still running'}{s.problems.length ? <span className="problem"> {s.problems.join('; ')}</span> : null}</small></li>)}</ul>
        {!!Object.keys(atlas.sources).length && <><h2>Sources</h2><p className="chips">{Object.entries(atlas.sources).map(([name, on]) => <span key={name} className={on ? 'on' : ''}>{name} {on ? 'on' : 'off'}</span>)}</p></>}
      </div>
    </section>
  );
}
