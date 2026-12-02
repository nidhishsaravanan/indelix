import { Archive, Clapperboard, FlaskConical, Globe, Server, ShieldAlert, ShieldCheck } from 'lucide-react';
import CertinClock from '../components/CertinClock';
import IncidentCard from '../components/IncidentCard';
import Timeline from '../components/Timeline';
import { Chip, PageHead, Panel } from '../components/ui';

const WITNESSES = [
  { id: 'victim-01', name: 'Victim server', desc: 'The app server. Assume the attacker gets root here.', icon: Server, color: 'var(--victim)' },
  { id: 'gateway-01', name: 'Network gateway', desc: 'Independent second witness of every request.', icon: Globe, color: 'var(--gateway)' },
  { id: 'collector-01', name: 'Off-host collector', desc: 'Receives every command the instant it runs.', icon: Archive, color: 'var(--collector)' },
];

export default function Live({ state, go, onPick, startDemo }) {
  const nodes = Object.fromEntries((state?.nodes || []).map((n) => [n.name, n]));
  const recent = state?.incidents || [];
  const incidents = state?.counters?.incidents || 0;
  const bad = incidents > 0 || (state?.nodes || []).some((n) => n.silent);

  return (
    <>
      <PageHead title="Live monitor"
        desc="Every second, each server's new log lines are sealed with a key that is destroyed a second later, fingerprinted onto a multi-party ledger and copied off-host. Erasing them only creates evidence."
        right={<div className="row"><button className="btn" onClick={startDemo}><Clapperboard size={15} /> Guided demo</button><button className="btn primary" onClick={() => go('lab')}><FlaskConical size={15} /> Attack lab</button></div>} />

      <div className={`banner ${bad ? 'bad' : 'ok'}`} style={{ marginBottom: 16 }}>
        <div className="ic">{bad ? <ShieldAlert size={24} /> : <ShieldCheck size={24} />}</div>
        <div className="grow">
          <h2>{bad ? `${incidents} tampering incident${incidents === 1 ? '' : 's'} on record` : 'All logs protected'}</h2>
          <p>{bad ? 'Each one is attributed, anchored on the ledger and — where content was erased — restored from the vault.' : 'Every server is sealing and anchoring. Nothing has been tampered with.'}</p>
        </div>
        {bad && <button className="btn" onClick={() => go('incidents')}>View incidents</button>}
      </div>

      <div className="grid cols-3" style={{ marginBottom: 16 }}>
        {WITNESSES.map((w) => {
          const n = nodes[w.id];
          const silent = n?.silent;
          return (
            <Panel key={w.id}>
              <div className="witness">
                <div className="av" style={{ background: 'var(--raised)', color: w.color }}><w.icon size={19} /></div>
                <div>
                  <h3>{w.name}</h3>
                  <p>{w.desc}</p>
                  {!n ? <Chip>starting…</Chip> : silent ? <Chip tone="bad"><span className="dot bad" /> Silent — recorded on-chain</Chip> : <Chip tone="ok"><span className="dot" /> Sealing every second</Chip>}
                </div>
              </div>
            </Panel>
          );
        })}
      </div>

      <div className="grid cols-main">
        <Panel title="Evidence timeline" sub="Each square is one second of one server's logs, sealed and anchored. Click any square to verify it yourself.">
          <Timeline epochs={state?.epochs || {}} nodes={state?.nodes || []} onPick={onPick} />
        </Panel>
        <div className="grid" style={{ alignContent: 'start' }}>
          {state?.certin?.started && <Panel title="CERT-In 6-hour reporting clock"><CertinClock certin={state.certin} /></Panel>}
          <Panel title="Recent incidents" sub="Each erase or silence attempt — who did it, with which command, recorded off the machine."
            right={recent.length > 0 && <button className="btn ghost sm" onClick={() => go('incidents')}>All</button>}>
            <div className="col">
              {recent.slice(0, 4).map((i) => <IncidentCard key={i.id} inc={i} onClick={() => go('incidents')} />)}
              {!recent.length && <div className="empty">No tampering so far.<br /><button className="btn sm" style={{ marginTop: 10 }} onClick={() => go('lab')}>Try to erase the logs</button></div>}
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
