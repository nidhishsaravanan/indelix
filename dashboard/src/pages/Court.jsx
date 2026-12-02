import { CheckCircle2, Download, ExternalLink, FileText, Printer, Timer } from 'lucide-react';
import { useEffect, useState } from 'react';
import CertinClock from '../components/CertinClock';
import { Hash, PageHead, Panel } from '../components/ui';
import { get, post, usePoll } from '../lib/api';
import { dateTime, timeMs } from '../lib/format';

const Blank = ({ v, w = 200 }) => (v ? <span className="fill">{v}</span> : <span className="blank" contentEditable suppressContentEditableWarning style={{ minWidth: w }} />);

function Certificate({ c }) {
  const A = c.partA, B = c.partB;
  return (
    <>
      <h3>{c.title}</h3>
      <p style={{ textAlign: 'center', fontSize: 12, marginTop: 0 }}>Pre-filled by Indelix — a human party signs Part A, a human expert signs Part B</p>
      <b>PART A</b>
      <p>I, <Blank />, son/daughter/spouse of <Blank />, residing at <Blank w={240} />, employed as <Blank w={150} />, do hereby solemnly affirm:</p>
      <p>I have produced the electronic record <Blank v={A.record} />, obtained from: <b>{A.source.type}</b> — <Blank v={A.source.detail} />.</p>
      <p>Make &amp; model: <Blank w={150} /> · Serial: <Blank w={120} /> · Identifier: <Blank v={A.device.identifier} /></p>
      <p>{A.lawfulControl}</p>
      <p>Hash value (<b>{A.hash.algorithm}</b>): <Blank v={A.hash.value || 'generate the report first'} /></p>
      <p>Place <Blank w={110} /> Date <Blank w={110} /> Signature <Blank w={160} /></p>
      <b>PART B</b>
      <p>I, <Blank />, employed as <Blank w={150} />, examined the record. {B.verification}</p>
      <p>Hash value ({B.hash.algorithm}): <Blank v={B.hash.value || 'generate the report first'} /></p>
      <p>Place <Blank w={110} /> Date <Blank w={110} /> Signature <Blank w={160} /></p>
      <p style={{ fontSize: 11, color: '#6b6352', fontStyle: 'italic' }}>{c.note}</p>
    </>
  );
}

function CertinDraft({ d }) {
  return (
    <>
      <h3>CERT-In incident report — draft</h3>
      <p style={{ textAlign: 'center', fontSize: 12, marginTop: 0 }}>Pre-filled · review before sending to incident@cert-in.org.in</p>
      <p><b>Time first noticed (blockchain time):</b> <span className="fill">{dateTime(d.timeFirstNoticed)}</span> · <b>Report by:</b> <span className="fill">{dateTime(d.reportingDeadline)}</span></p>
      <p><b>Organisation:</b> <Blank /> <b>Contact:</b> <Blank w={150} /></p>
      <b>Type of incident (Annexure I)</b>
      <div style={{ columns: 2, fontSize: 12, margin: '6px 0 12px' }}>{d.incidentTypes.annexureI.map((t) => <div key={t}>{d.incidentTypes.selected.includes(t) ? '☑' : '☐'} {t}</div>)}</div>
      <p><b>Systems affected:</b> {d.systemsAffected.map((s) => `${s.host} — ${s.role}`).join('; ')}</p>
      <p><b>Indicators:</b> IPs {d.indicators.ipAddresses.join(', ') || '—'} · MITRE {d.indicators.mitre.join(', ') || '—'}</p>
      <div style={{ fontFamily: 'var(--mono)', fontSize: 11, background: '#ede6d3', padding: 8, borderRadius: 4 }}>
        {d.indicators.commands.slice(0, 12).map((c, i) => <div key={i}>{c.user} $ {c.command} — {c.kind}</div>)}
        {!d.indicators.commands.length && '—'}
      </div>
      <p><b>Logs preserved:</b> {d.logsPreserved}</p>
    </>
  );
}

/** The one-click evidence report: everything an auditor, CERT-In or a court needs, on paper. */
function Report({ r }) {
  const { bundle, incidents, findings, alerts, cert, certin, state } = r;
  const silences = alerts.filter((a) => a.event === 'SilenceBreach');
  const restored = incidents.reduce((n, i) => n + (i.erasedLines || 0), 0);
  const tampered = findings.filter((f) => f.status === 'TAMPERED').length;
  const deleted = findings.filter((f) => f.status === 'RESTORED').length;
  return (
    <div className="doc report printable">
      <h3 style={{ fontSize: 18 }}>INDELIX EVIDENCE REPORT</h3>
      <p style={{ textAlign: 'center', fontSize: 12, marginTop: 0 }}>Generated {dateTime(Date.now() / 1000)} · host {bundle.node} · seconds {bundle.range[0]}–{bundle.range[1]}</p>

      <h2>1. Summary</h2>
      <table><tbody>
        <tr><td>Tampering incidents</td><td><b>{incidents.length}</b></td><td>Log lines restored from the vault</td><td><b>{restored}</b></td></tr>
        <tr><td>Seconds tampered on the host</td><td><b>{tampered}</b></td><td>Seconds deleted on the host (restored)</td><td><b>{deleted}</b></td></tr>
        <tr><td>Blind periods (server went silent)</td><td><b>{silences.length}</b></td><td>CERT-In clock started</td><td><b>{state?.certin?.started ? dateTime(state.certin.noticedAt) : 'not started'}</b></td></tr>
      </tbody></table>

      <h2>2. Incident timeline — who did what</h2>
      <table>
        <thead><tr><th>Time</th><th>What happened</th><th>Who / command</th><th>Recorded by</th><th>Restored</th></tr></thead>
        <tbody>{incidents.map((i) => (
          <tr key={i.id}>
            <td className="mono">{timeMs(i.startMs).slice(0, 8)}</td>
            <td><b>{i.headline}</b><div style={{ fontSize: 11 }}>{i.mitre.join(', ')}</div></td>
            <td className="mono">{i.who ? `${i.who.user} $ ${i.who.command.length > 90 ? i.who.command.slice(0, 90) + '…' : i.who.command}` : (i.note || '—')}</td>
            <td style={{ fontSize: 11.5 }}>{i.witnesses.join(', ')}{i.receipts[0] ? ` · block #${i.receipts[0].block}` : ''}</td>
            <td>{i.erasedLines || '—'}</td>
          </tr>
        ))}{!incidents.length && <tr><td colSpan={5}>No tampering recorded.</td></tr>}</tbody>
      </table>

      {incidents.some((i) => i.receipts.some((x) => x.restore?.erased)) && <>
        <h2>3. Restored log lines (from the off-host vault, each matching its on-chain fingerprint)</h2>
        {incidents.flatMap((i) => i.receipts.filter((x) => x.restore?.erased).map((x) => (
          <div key={x.id} style={{ marginBottom: 8 }}>
            <div style={{ fontSize: 12 }}><b>{i.headline}</b> — {x.restore.erased} line(s) of {x.restore.file}{x.restore.erased > 8 ? ' (first 8 shown)' : ''}</div>
            {x.restore.lines.slice(0, 8).map((l) => <div key={l.seq} className="restored">{l.line}</div>)}
          </div>
        )))}
      </>}

      <h2>4. Blockchain proof</h2>
      <table><tbody>
        <tr><td>Ledger contract</td><td className="mono">{state?.chain?.contract} (chain {state?.chain?.chainId})</td></tr>
        <tr><td>Evidence bundle SHA-256</td><td className="mono">{bundle.sha256}</td></tr>
        <tr><td>Contents</td><td>{bundle.epochs} anchored seconds · {bundle.receipts} tamper receipts · {bundle.disclosed + bundle.receipts} Merkle inclusion proofs · {bundle.pqSeals} post-quantum seals · {bundle.findings} findings</td></tr>
        <tr><td>How to verify</td><td>Open the Indelix court verifier (one HTML file), load the bundle and point it at any ledger node. It recomputes every fingerprint and proof itself — no trust in the company or in Indelix.</td></tr>
      </tbody></table>

      <h2>5. Certificate — Bharatiya Sakshya Adhiniyam 2023, s.63(4)</h2>
      {cert && <Certificate c={cert} />}

      <h2>6. CERT-In incident report (draft)</h2>
      {certin && <CertinDraft d={certin} />}
    </div>
  );
}

export default function Court({ state }) {
  const [report, setReport] = useState(null);
  const [busy, setBusy] = useState(false);
  const [doc, setDoc] = useState('report');
  const [cert, setCert] = useState(null);
  const certin = usePoll('/api/certin-draft', 10000);
  useEffect(() => { get('/api/cert-63').then(setCert).catch(() => {}); }, []);

  const make = async () => {
    setBusy(true);
    try {
      const bundle = await post('/api/bundle?node=victim-01');
      const [incidents, findings, alerts, c, ci] = await Promise.all([get('/api/incidents'), get('/api/findings'), get('/api/alerts'), get('/api/cert-63'), get('/api/certin-draft')]);
      setCert(c);
      setReport({ bundle, incidents: [...incidents].reverse(), findings, alerts, cert: c, certin: ci, state });
      setDoc('report');
    } finally { setBusy(false); }
  };

  return (
    <>
      <PageHead title="Court evidence"
        desc="One click produces the full evidence report. Anyone — an auditor, CERT-In or a judge — can verify it in a browser without trusting this system or the company." />
      <div className="grid cols-3" style={{ marginBottom: 16 }}>
        <Panel>
          <div className="row" style={{ marginBottom: 10 }}><span className="step">1</span><b>Generate the evidence report</b></div>
          <p className="faint small" style={{ marginTop: 0 }}>Timeline, what changed, who did it, restored lines, blockchain proof, the s.63(4) certificate and the CERT-In draft.</p>
          <button className="btn primary" onClick={make} disabled={busy}><FileText size={15} /> {busy ? 'Building…' : 'Generate evidence report'}</button>
          {report && (
            <div style={{ marginTop: 12 }} className="col">
              <div className="small">Bundle SHA-256 <Hash value={'0x' + report.bundle.sha256} n={8} /></div>
              <div className="row wrap">
                <button className="btn sm" onClick={() => { setDoc('report'); setTimeout(() => window.print(), 50); }}><Printer size={14} /> Print / PDF</button>
                <a className="btn sm" href={`/api/bundle/${report.bundle.sha256}`} download><Download size={14} /> Bundle file</a>
              </div>
            </div>
          )}
        </Panel>
        <Panel>
          <div className="row" style={{ marginBottom: 10 }}><span className="step">2</span><b>Verify independently</b></div>
          <p className="faint small" style={{ marginTop: 0 }}>The court verifier is one HTML file that talks only to the blockchain — it works even with this dashboard switched off.</p>
          <div className="row wrap">
            <a className="btn primary" href="/api/verifier" target="_blank" rel="noreferrer"><ExternalLink size={15} /> Open verifier</a>
            <a className="btn" href="/api/verifier" download="indelix-court-verifier.html"><Download size={15} /> Save file</a>
          </div>
        </Panel>
        <Panel>
          <div className="row" style={{ marginBottom: 10 }}><span className="step">3</span><b>CERT-In compliance</b></div>
          <div className="col" style={{ gap: 6 }}>
            <div className="row small"><CheckCircle2 size={14} color="var(--ok)" /> Logs kept {state?.vault?.retentionDays || 180} days (append-only vault, in India)</div>
            <div className="row small"><Timer size={14} color={state?.certin?.started ? 'var(--warn)' : 'var(--ok)'} /> 6-hour reporting clock</div>
          </div>
          <div style={{ marginTop: 10 }}><CertinClock certin={state?.certin} /></div>
        </Panel>
      </div>

      <Panel title="Documents" sub="Blank fields are for people to fill in and sign."
        right={<div className="row">
          <div className="tabs">
            <button className={doc === 'report' ? 'on' : ''} onClick={() => setDoc('report')}>Evidence report</button>
            <button className={doc === 'cert' ? 'on' : ''} onClick={() => setDoc('cert')}>s.63(4) certificate</button>
            <button className={doc === 'certin' ? 'on' : ''} onClick={() => setDoc('certin')}>CERT-In report</button>
          </div>
          <button className="btn sm" onClick={() => window.print()}><Printer size={14} /> Print</button>
        </div>}>
        <div style={{ maxWidth: 900, margin: '0 auto' }}>
          {doc === 'report' && (report ? <Report r={report} /> : <div className="empty">Press <b>Generate evidence report</b> above — it takes about a second.</div>)}
          {doc === 'cert' && cert && <div className="doc printable"><Certificate c={cert} /></div>}
          {doc === 'certin' && certin && <div className="doc printable"><CertinDraft d={certin} /></div>}
        </div>
      </Panel>
    </>
  );
}
