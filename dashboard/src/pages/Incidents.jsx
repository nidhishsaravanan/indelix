import { Download, Upload, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import ReceiptCard from '../components/ReceiptCard';
import { Chip, PageHead, Panel } from '../components/ui';
import { post, usePoll } from '../lib/api';
import { timeMs, timeOf } from '../lib/format';

function RestoreDrawer({ r, onClose }) {
  const [res, setRes] = useState(null);
  const rs = r.restore;
  const write = async () => {
    setRes({ busy: true });
    try { setRes(await post(`/api/restore/${encodeURIComponent(r.id)}/apply`)); } catch (e) { setRes({ error: String(e) }); }
  };
  return (
    <>
      <div className="back" onClick={onClose} />
      <aside className="drawer">
        <div className="row" style={{ marginBottom: 14 }}>
          <div>
            <div className="label">Restored from the off-host vault</div>
            <h2 style={{ margin: '4px 0 0', fontSize: 18 }}>{rs.erased.toLocaleString()} erased line(s) of {rs.file}</h2>
            <div className="faint small">{rs.verifiedAgainstChain ? 'Every source second was verified against its on-chain Merkle root.' : 'Verification pending.'}</div>
          </div>
          <div className="grow" />
          <button className="btn ghost" onClick={onClose}><X size={18} /></button>
        </div>
        <div className="row wrap" style={{ marginBottom: 12 }}>
          <button className="btn primary sm" onClick={write} disabled={res?.busy}><Upload size={14} /> Write back to the server ({rs.file}.restored)</button>
          <a className="btn sm" href={`/api/restore/${encodeURIComponent(r.id)}`} target="_blank" rel="noreferrer"><Download size={14} /> Download</a>
          {res?.ok && <Chip tone="ok">written to {res.path}</Chip>}
          {res?.error && <Chip tone="bad">{res.error}</Chip>}
        </div>
        <div className="diff">{rs.lines.map((l) => <div key={l.seq} className="add">{l.line}</div>)}</div>
      </aside>
    </>
  );
}

/** Collapse runs of consecutive "deleted on host, restored from vault" seconds into one row. */
function groupFindings(findings) {
  const sorted = [...findings].sort((a, b) => (a.node === b.node ? a.epoch - b.epoch : a.node < b.node ? -1 : 1));
  const out = [];
  for (const f of sorted) {
    const last = out[out.length - 1];
    if (last && f.status === 'RESTORED' && last.status === 'RESTORED' && last.node === f.node && f.epoch === last.to + 1) {
      last.to = f.epoch; last.lines += f.findings.length; last.blockTs = f.blockTs;
    } else {
      out.push({ ...f, from: f.epoch, to: f.epoch, lines: f.findings.length });
    }
  }
  return out.sort((a, b) => b.blockTs - a.blockTs);
}

const ALERT_TEXT = { SilenceBreach: 'Server went silent', SilenceEnded: 'Server resumed', ClockSkew: 'Clock skew', CorrelationAlert: 'Ghost session', VaultRefused: 'Vault refused a rewrite', NodeReset: 'Key era reset' };

export default function Incidents({ onPick }) {
  const incidents = usePoll('/api/incidents', 2000) || [];
  const findings = usePoll('/api/findings', 3000) || [];
  const alerts = (usePoll('/api/alerts', 3000) || []).filter((a) => a.severity !== 'info' || a.event === 'SilenceEnded');
  const [sel, setSel] = useState(null);
  const [restore, setRestore] = useState(null);
  useEffect(() => { if (incidents.length && !incidents.find((i) => i.id === sel)) setSel(incidents[0].id); }, [incidents, sel]);
  const inc = incidents.find((i) => i.id === sel);

  return (
    <>
      <PageHead title="Incidents" desc='Like WhatsApp&apos;s "This message was deleted" — except Indelix records who deleted it, with which command, when, and restores what it said.' />
      {!incidents.length ? (
        <Panel><div className="empty">No incidents yet. Run an attack in the Attack lab — it will appear here within a second.</div></Panel>
      ) : (
        <div className="grid" style={{ gridTemplateColumns: 'minmax(240px, 300px) minmax(0, 1fr)' }}>
          <Panel title="All incidents" sub={`${incidents.length} recorded`}>
            <div className="list" style={{ maxHeight: '70vh', overflowY: 'auto' }}>
              {incidents.map((i) => (
                <button key={i.id} className={`item ${sel === i.id ? 'on' : ''}`} onClick={() => setSel(i.id)}>
                  <span style={{ minWidth: 0, flex: 1 }}>
                    <span className="row"><span className="nm">{i.headline}</span><span className="grow" /><span className="faint small">{timeMs(i.startMs).slice(0, 8)}</span></span>
                    <div className="sub">{i.who?.command || i.receipts[0]?.path || ''}</div>
                  </span>
                </button>
              ))}
            </div>
          </Panel>
          {inc && (
            <div className="grid" style={{ alignContent: 'start' }}>
              <Panel title={inc.headline} sub={`${inc.id} · ${timeMs(inc.startMs)} · witnesses: ${inc.witnesses.join(', ')}`}
                right={<div className="row wrap">{inc.mitre.map((m) => <Chip key={m}>{m}</Chip>)}</div>}>
                {inc.who ? (
                  <div className="kv" style={{ marginBottom: 14 }}>
                    <div>Who</div><div><b>{inc.who.user}</b> (uid {inc.who.uid}) on {inc.who.host}</div>
                    <div>Command</div><div className="mono" style={{ maxHeight: 96, overflowY: 'auto', wordBreak: 'break-all' }}>{inc.who.command}</div>
                    <div>Session</div><div>tty {inc.who.tty} · pid {inc.who.pid} · parent {inc.who.ppid} · cwd {inc.who.cwd}</div>
                  </div>
                ) : <p className="muted" style={{ marginTop: 0 }}>{inc.note || 'No command receipt for this incident — it was caught by the file sensor and the ledger.'}</p>}
                {inc.gatewayLine && <><div className="label" style={{ marginBottom: 6 }}>What the gateway witnessed (sealed, on-chain)</div><div className="diff" style={{ marginBottom: 14 }}><div className="del">{inc.gatewayLine}</div></div></>}
                {inc.receipts.length > 0 && <div className="label" style={{ marginBottom: 8 }}>Receipts ({inc.receipts.length})</div>}
                <div className="col">{inc.receipts.map((r) => <ReceiptCard key={r.id} r={r} onRestore={setRestore} />)}</div>
              </Panel>
            </div>
          )}
        </div>
      )}

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Panel title="Ledger findings" sub="Seconds whose stored copy no longer matches its anchored fingerprint">
          <div className="col" style={{ maxHeight: 420, overflowY: 'auto' }}>
            {groupFindings(findings).slice(0, 30).map((f) => {
              const diff = f.findings.filter((x) => x.original || x.found).slice(0, 2);
              const range = f.from === f.to ? `second #${f.from}` : `seconds #${f.from}–#${f.to}`;
              return (
                <div key={`${f.node}-${f.from}`} className="rec" onClick={() => onPick(f.node, f.to)}>
                  <div className="row small" style={{ gap: 8 }}>
                    <Chip tone={f.status === 'RESTORED' ? 'info' : 'bad'}>{f.status === 'RESTORED' ? 'deleted on host · restored' : f.status.toLowerCase()}</Chip>
                    <span>{f.node} · {range}{f.status === 'RESTORED' ? ` · ${f.lines} lines` : ''}</span>
                    {f.kinds.FORWARD_INTEGRITY_VIOLATION && <Chip tone="bad">forged with a stolen key</Chip>}
                    <span className="grow" /><span className="faint">{timeOf(f.blockTs)}</span>
                  </div>
                  {diff.length > 0 && f.status !== 'RESTORED' && (
                    <div className="diff" style={{ marginTop: 6 }}>{diff.map((x, i) => <div key={i}>{x.original && <div className="add">{x.original}</div>}{x.found && <div className="del">{x.found}</div>}</div>)}</div>
                  )}
                </div>
              );
            })}
            {!findings.length && <div className="empty">Every stored second matches the ledger.</div>}
          </div>
        </Panel>
        <Panel title="Other on-chain alerts" sub="Silence, clock skew, ghost sessions, refused rewrites">
          <div className="col" style={{ maxHeight: 420, overflowY: 'auto', gap: 6 }}>
            {alerts.slice(0, 30).map((a, k) => (
              <div key={k} className="row small" style={{ alignItems: 'flex-start', padding: '7px 0', borderBottom: '1px solid var(--line)' }}>
                <span className={`dot ${a.severity === 'info' ? '' : 'bad'}`} style={{ marginTop: 6 }} />
                <div className="grow"><b>{ALERT_TEXT[a.event] || a.title}</b> <span className="faint">· {a.node}</span><div className="faint">{a.text}</div></div>
                <span className="faint">{timeOf(a.ts)}</span>
              </div>
            ))}
            {!alerts.length && <div className="empty">No alerts.</div>}
          </div>
        </Panel>
      </div>
      {restore && <RestoreDrawer r={restore} onClose={() => setRestore(null)} />}
    </>
  );
}
