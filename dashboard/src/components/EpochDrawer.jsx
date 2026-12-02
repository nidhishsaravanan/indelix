import { ShieldCheck, ShieldX, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { get } from '../lib/api';
import { leafOf, verifyInclusion } from '../lib/crypto';
import { dateTime, timeMs } from '../lib/format';
import { Chip, Hash } from './ui';

const STATUS = { VALID: ['ok', 'Verified'], RESTORED: ['info', 'Deleted on host — restored from vault'], TAMPERED: ['bad', 'Tampered'], DELETED_UNRECOVERABLE: ['bad', 'Deleted'] };

/** One sealed second: on-chain anchor, findings, and every line — each one re-verified in this browser. */
export default function EpochDrawer({ pick, onClose }) {
  const [d, setD] = useState(null);
  const [proofs, setProofs] = useState({});
  useEffect(() => {
    setD(null); setProofs({});
    if (pick) get(`/api/epoch/${pick.node}/${pick.epoch}`).then(setD).catch((e) => setD({ error: String(e) }));
  }, [pick]);
  useEffect(() => {
    if (!d?.records?.length) return;
    (async () => {
      const out = {};
      for (const r of d.records) {
        const leaf = await leafOf({ ...r, node: pick.node });
        out[r.seq] = (await verifyInclusion(leaf, r.index, d.treeSize, r.proof, d.anchor.root)).ok;
      }
      setProofs(out);
    })();
  }, [d, pick]);
  if (!pick) return null;
  const st = STATUS[d?.result?.status] || ['', 'Verifying…'];
  const okCount = Object.values(proofs).filter(Boolean).length;
  return (
    <>
      <div className="back" onClick={onClose} />
      <aside className="drawer">
        <div className="row" style={{ marginBottom: 16 }}>
          <div>
            <div className="label">{pick.node} · second #{pick.epoch}</div>
            <div className="row" style={{ marginTop: 4, gap: 8 }}><Chip tone={st[0]}>{st[1]}</Chip>{d?.result?.late && <Chip tone="warn">anchored late · {d.result.late_status}</Chip>}</div>
          </div>
          <div className="grow" />
          <button className="btn ghost" onClick={onClose}><X size={18} /></button>
        </div>
        {!d && <div className="empty">Reading the ledger…</div>}
        {d?.error && <div className="empty">{d.error}</div>}
        {d?.anchor && (
          <>
            <div className="panel" style={{ marginBottom: 14 }}>
              <div className="label" style={{ marginBottom: 8 }}>On the ledger</div>
              <div className="kv">
                <div>Merkle root</div><div><Hash value={d.anchor.root} n={12} /></div>
                <div>Chain hash</div><div><Hash value={d.anchor.chainHash} n={12} /></div>
                <div>Transaction</div><div><Hash value={d.anchor.tx} n={12} /> <span className="faint small">block #{d.anchor.block}</span></div>
                <div>Host clock</div><div>{dateTime(d.anchor.hostTsSec)}</div>
                <div>Consensus clock</div><div>{dateTime(d.anchor.blockTs)}</div>
              </div>
            </div>
            {d.result?.findings?.length > 0 && (
              <div className="panel" style={{ marginBottom: 14, borderColor: 'rgba(244,63,94,0.35)' }}>
                <div className="label" style={{ marginBottom: 8 }}>What changed</div>
                <div className="col" style={{ gap: 8 }}>
                  {d.result.findings.slice(0, 20).map((f, i) => (
                    <div key={i}>
                      <div className="small"><Chip tone="bad">{f.type.replace(/_/g, ' ').toLowerCase()}</Chip> <span className="faint">line #{f.seq ?? '—'}</span></div>
                      {(f.original || f.found) && <div className="diff" style={{ marginTop: 5 }}>
                        {f.original && <div className="add">+ {f.original}</div>}
                        {f.found && <div className="del">− {f.found}</div>}
                      </div>}
                    </div>
                  ))}
                </div>
              </div>
            )}
            <div className="row" style={{ marginBottom: 8 }}>
              <div className="label">Sealed lines ({d.records.length})</div>
              <div className="grow" />
              {d.records.length > 0 && (okCount === d.records.length
                ? <Chip tone="ok"><ShieldCheck size={12} /> {okCount}/{d.records.length} proofs verified in your browser</Chip>
                : <Chip>{okCount}/{d.records.length} verified</Chip>)}
            </div>
            <div className="col" style={{ gap: 6 }}>
              {d.records.map((r) => (
                <div key={r.seq} className="rec">
                  <div className="row small" style={{ gap: 8, marginBottom: 2 }}>
                    {proofs[r.seq] === undefined ? null : proofs[r.seq] ? <ShieldCheck size={13} color="var(--ok)" /> : <ShieldX size={13} color="var(--bad)" />}
                    <span className="faint">#{r.seq} · {r.src}{r.rk ? ` · ${r.rk}` : ''} · {timeMs(r.ts)}</span>
                  </div>
                  <div className="line">{r.line}</div>
                </div>
              ))}
              {!d.records.length && <div className="empty">No log lines in this second. It was still anchored as a heartbeat, so silence can't be faked.</div>}
            </div>
          </>
        )}
      </aside>
    </>
  );
}
