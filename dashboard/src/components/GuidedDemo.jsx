import { ChevronLeft, ChevronRight, Play, X } from 'lucide-react';
import { useState } from 'react';
import { post } from '../lib/api';

// README §15.2 — the 3-minute demo. Read the line aloud, press "Run" where there is one, then "Next".
const STEPS = [
  { page: 'live', say: 'A live server under normal traffic. Every square is one second of logs — sealed, and witnessed by a ledger run by several organisations.' },
  { page: 'ledger', say: "This is that ledger. Each second's fingerprint links to the one before it — the contract refuses gaps, forks and rewrites." },
  { page: 'lab', say: "I'm the attacker, and I have root." },
  { page: 'lab', attack: 'a01', say: "I'll remove my IP from the logs.", after: 'Receipt: root ran sed -i — recorded off the machine. The erased lines are restored from the vault.' },
  { page: 'lab', attack: 'a03', say: "Forget it — I'll delete everything.", after: 'rm -rf by root is already on another machine. Every deleted line is restored and matches the ledger.' },
  { page: 'live', attack: 'a04', say: "Then I'll kill the logger.", after: 'The pkill receipt reaches the ledger first. Then the silence is recorded on-chain and the CERT-In 6-hour clock starts.' },
  { page: 'lab', attack: 'a06', heal: true, say: "I stole the current key; I'll rewrite yesterday.", after: "Today's key can't recreate yesterday's: the forged second fails its anchored root — forward-integrity violation." },
  { page: 'lab', attack: 'a07', say: 'Clever attacker: I hook the logger so my next login never appears.', after: 'The gateway saw the login; the server never logged it. Ghost session — caught by a second witness.' },
  { page: 'incidents', say: 'Like WhatsApp\'s "This message was deleted" — except we know who deleted it, how, and what it said.' },
  { page: 'court', say: "Now the court. I'll switch off our own servers.", after: 'Generate the bundle and open the verifier: it talks only to the ledger and checks every proof itself.' },
  { page: 'incidents', heal: true, say: 'The cover-up became the confession.' },
];

export default function GuidedDemo({ open, onClose, go }) {
  const [i, setI] = useState(0);
  const [fired, setFired] = useState({});
  if (!open) return null;
  const s = STEPS[i];
  const to = async (k) => {
    setI(k);
    go(STEPS[k].page);
    if (STEPS[k].heal) await post('/api/demo/heal').catch(() => {});
  };
  const run = async () => {
    const { run: id } = await post(`/api/attacks/${s.attack}`);
    window.__indelixRun = { id, attack: s.attack };
    window.dispatchEvent(new CustomEvent('indelix:run', { detail: window.__indelixRun }));
    setFired((f) => ({ ...f, [i]: true }));
  };
  return (
    <div className="demo">
      <div className="row" style={{ alignItems: 'flex-start', gap: 14 }}>
        <div className="grow">
          <div className="label" style={{ marginBottom: 4 }}>Guided demo · step {i + 1} of {STEPS.length}</div>
          <div className="say">“{s.say}”</div>
          {s.after && fired[i] && <div className="muted small" style={{ marginTop: 6 }}>{s.after}</div>}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <button className="btn sm" disabled={i === 0} onClick={() => to(i - 1)}><ChevronLeft size={15} /></button>
          {s.attack && <button className="btn danger sm" disabled={fired[i]} onClick={run}><Play size={13} /> {fired[i] ? 'Running' : 'Run attack'}</button>}
          <button className="btn primary sm" disabled={i === STEPS.length - 1} onClick={() => to(i + 1)}>Next <ChevronRight size={15} /></button>
          <button className="btn ghost sm" onClick={onClose}><X size={15} /></button>
        </div>
      </div>
      <div className="bar">{STEPS.map((_, k) => <i key={k} className={k <= i ? 'on' : ''} onClick={() => to(k)} />)}</div>
    </div>
  );
}
