import { Boxes, Clapperboard, FlaskConical, Gavel, Activity, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import EpochDrawer from './components/EpochDrawer';
import GuidedDemo from './components/GuidedDemo';
import { useLive } from './lib/api';
import AttackLab from './pages/AttackLab';
import Blockchain from './pages/Blockchain';
import Court from './pages/Court';
import Incidents from './pages/Incidents';
import Live from './pages/Live';

const ROUTES = [
  { id: 'live', label: 'Live monitor', icon: Activity },
  { id: 'lab', label: 'Attack lab', icon: FlaskConical },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'ledger', label: 'Blockchain', icon: Boxes },
  { id: 'court', label: 'Court evidence', icon: Gavel },
];
const current = () => {
  const h = window.location.hash.replace('#/', '');
  return ROUTES.some((r) => r.id === h) ? h : 'live';
};

export default function App() {
  const { state, toast, setToast } = useLive();
  const [route, setRoute] = useState(current());
  const [pick, setPick] = useState(null);
  const [demo, setDemo] = useState(false);
  useEffect(() => {
    const on = () => setRoute(current());
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  useEffect(() => { document.querySelector('.main')?.scrollTo({ top: 0 }); }, [route]);
  const go = (id) => { window.location.hash = `#/${id}`; };
  const openEpoch = (node, epoch) => setPick({ node, epoch });
  const incidents = state?.counters?.incidents || 0;

  const page = {
    live: <Live state={state} go={go} onPick={openEpoch} startDemo={() => setDemo(true)} />,
    lab: <AttackLab state={state} />,
    incidents: <Incidents state={state} onPick={openEpoch} />,
    ledger: <Blockchain onPick={openEpoch} />,
    court: <Court state={state} />,
  }[route];

  return (
    <div className="app">
      <aside className="side">
        <div className="logo">
          <svg viewBox="0 0 64 64"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#b3a8ff" /><stop offset="1" stopColor="#22d3ee" /></linearGradient></defs>
            <path d="M32 6c8 11 18 20 18 32a18 18 0 0 1-36 0C14 26 24 17 32 6z" fill="url(#lg)" /><path d="M25 40h14M32 31v17" stroke="#080a14" strokeWidth="4" strokeLinecap="round" /></svg>
          <div><b>INDELIX</b><small>Logs the attacker can't erase</small></div>
        </div>
        <nav className="nav">
          {ROUTES.map((r) => (
            <button key={r.id} className={route === r.id ? 'on' : ''} onClick={() => go(r.id)}>
              <r.icon size={17} /> {r.label}
              {r.id === 'incidents' && incidents > 0 && <span className="chip bad" style={{ marginLeft: 'auto', padding: '0 7px' }}>{incidents}</span>}
            </button>
          ))}
        </nav>
        <div className="side-foot">
          <button className="btn" onClick={() => setDemo((d) => !d)}><Clapperboard size={15} /> {demo ? 'Close guided demo' : 'Guided demo'}</button>
        </div>
      </aside>
      <main className="main">
        <div className="page">{page}</div>
      </main>
      <EpochDrawer pick={pick} onClose={() => setPick(null)} />
      <GuidedDemo open={demo} onClose={() => setDemo(false)} go={go} />
      {toast && (
        <div className="toast" onClick={() => setToast(null)}>
          <div className="row" style={{ gap: 8, fontWeight: 600 }}><ShieldAlert size={15} color="#fb7185" /> {toast.title}</div>
          {toast.text && <div className="mono faint" style={{ fontSize: 11.5, marginTop: 4, wordBreak: 'break-all' }}>{toast.text}</div>}
        </div>
      )}
    </div>
  );
}
