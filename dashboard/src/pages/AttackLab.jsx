import { CheckCircle2, Circle, Loader2, Play, RotateCcw } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import ReceiptCard from '../components/ReceiptCard';
import { PageHead, Panel } from '../components/ui';
import { get, post, usePoll } from '../lib/api';

function Terminal({ text, running }) {
  const ref = useRef(null);
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [text]);
  return (
    <div className="term" ref={ref}>
      {text ? text.split('\n').map((l, i) => (
        <div key={i} className={/^\s*\[(attacker|insider)@/.test(l) ? 'p' : /✓|REFUSED|→/.test(l) ? 'ok' : /^\s*\(/.test(l) ? 'n' : ''}>{l || ' '}</div>
      )) : <span className="n">root@victim-01 — press “Run as root”.</span>}
      {running && <span className="n">…</span>}
    </div>
  );
}

export default function AttackLab({ state }) {
  const attacks = usePoll('/api/attacks', 60000) || [];
  const [sel, setSel] = useState('a01');
  const [run, setRun] = useState(null);
  const [msg, setMsg] = useState('');

  // follow a run (also runs started by the guided demo)
  useEffect(() => {
    const adopt = (r) => { if (r?.id) { setSel(r.attack); setRun({ id: r.id, attack: r.attack, output: '', checks: [] }); } };
    adopt(window.__indelixRun);
    const on = (e) => adopt(e.detail);
    window.addEventListener('indelix:run', on);
    return () => window.removeEventListener('indelix:run', on);
  }, []);
  useEffect(() => {
    if (!run?.id) return undefined;
    let alive = true, t;
    const tick = async () => {
      try {
        const st = await get(`/api/attacks/runs/${run.id}`);
        if (!alive) return;
        setRun(st);
        if (st.finishedAt && (st.checks.every((c) => c.ok) || st.elapsed > 60)) return;
      } catch { /* retry */ }
      if (alive) t = setTimeout(tick, 500);
    };
    tick();
    return () => { alive = false; clearTimeout(t); };
  }, [run?.id]);

  const a = attacks.find((x) => x.id === sel);
  const mine = run?.attack === sel ? run : null;
  const checks = mine?.checks?.length ? mine.checks : (a?.expect || []).map((e) => ({ ...e, ok: false }));
  const running = mine && !mine.finishedAt;
  const done = mine && checks.length && checks.every((c) => c.ok);
  const first = Math.min(...checks.filter((c) => c.ok && c.key !== 'certin' && !c.key.startsWith('output')).map((c) => c.afterSec), Infinity);
  const left = (state?.receipts || []).filter((r) => mine && r.seen >= mine.startedAt && r.kind !== 'MAINTENANCE');

  const start = async () => {
    const { run: id } = await post(`/api/attacks/${sel}`);
    setRun({ id, attack: sel, output: '', checks: [] });
  };
  const heal = async () => {
    setMsg('Resetting…');
    try { await post('/api/demo/heal'); setMsg('Victim reset: agent running, firewall flushed, demo hooks removed.'); } catch (e) { setMsg(String(e)); }
    setTimeout(() => setMsg(''), 5000);
  };

  return (
    <>
      <PageHead title="Attack lab"
        desc="Each attack runs a real command as root inside the victim server — exactly what an intruder would type. Pick one, run it, and watch what Indelix records."
        right={<div className="row">{msg && <span className="faint small">{msg}</span>}<button className="btn" onClick={heal}><RotateCcw size={14} /> Reset victim</button></div>} />
      <div className="grid" style={{ gridTemplateColumns: 'minmax(250px, 320px) minmax(0, 1fr)' }}>
        <Panel title="Attacks" sub="MITRE ATT&CK v19+">
          <div className="list">
            {attacks.map((x) => (
              <button key={x.id} className={`item ${sel === x.id ? 'on' : ''}`} onClick={() => setSel(x.id)}>
                <span className="id">{x.id.toUpperCase()}</span>
                <span style={{ minWidth: 0 }}>
                  <span className="nm">{x.name}</span> {x.simulated && <span className="sim">SIM</span>}
                  <div className="sub">{x.cmd}</div>
                </span>
              </button>
            ))}
          </div>
        </Panel>
        <div className="grid" style={{ alignContent: 'start' }}>
          {a && (
            <Panel title={`${a.id.toUpperCase()} — ${a.name}`} sub={`MITRE ${a.mitre}`}
              right={<button className="btn danger" onClick={start} disabled={running}>{running ? <Loader2 size={15} className="spin" /> : <Play size={15} />} {running ? 'Running…' : 'Run as root'}</button>}>
              <p style={{ margin: '0 0 4px', fontSize: 15 }}>“{a.story}”</p>
              <p className="faint small" style={{ margin: '0 0 12px' }}>Why ordinary log hashing fails here: {a.defeats}{a.simulated ? ' · This attack uses a labelled DEMO_MODE simulation hook.' : ''}</p>
              <Terminal text={mine?.output || ''} running={running} />
            </Panel>
          )}
          <Panel title="What Indelix recorded" sub="Each line is independent evidence, observed by the off-host monitor.">
            <div className="col" style={{ gap: 8 }}>
              {checks.map((c) => (
                <div key={c.key} className={`check ${c.ok ? 'ok' : ''}`}>
                  {c.ok ? <CheckCircle2 size={16} color="var(--ok)" /> : running ? <Loader2 size={16} className="spin" color="var(--text-3)" /> : <Circle size={16} color="var(--text-3)" />}
                  <span>{c.label}</span>
                  {c.ok && <span className="t">{c.afterSec.toFixed(2)} s</span>}
                </div>
              ))}
              {done && Number.isFinite(first) && (
                <div className="result"><CheckCircle2 size={18} /> <b>Caught.</b> First independent evidence {first.toFixed(2)} s after the command started.</div>
              )}
            </div>
          </Panel>
          {left.length > 0 && (
            <Panel title="Receipts this attack created">
              <div className="col">{left.slice(0, 4).map((r) => <ReceiptCard key={r.id} r={r} />)}</div>
            </Panel>
          )}
        </div>
      </div>
    </>
  );
}
