import './style.css';
import { sha256Hex, verifyBundle } from './verify.js';

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const ts = (s) => (s ? new Date(s * 1000).toLocaleString('en-IN', { hour12: false, timeZone: 'Asia/Kolkata' }) + ' IST' : '—');
const state = { bundle: null, raw: null, sha: null, result: null };

$('#app').innerHTML = `
<header class="top glass">
  <svg class="logo" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#a48bff"/><stop offset="1" stop-color="#22e1ff"/></linearGradient></defs>
  <path d="M32 6c8 11 18 20 18 32a18 18 0 0 1-36 0C14 26 24 17 32 6z" fill="url(#g)"/><path d="M25 40h14M32 31v17" stroke="#070814" stroke-width="4" stroke-linecap="round"/></svg>
  <div><div class="title">INDELIX · COURT VERIFIER</div><div class="sub">One static file. Runs entirely in this browser. Talks only to the public ledger — never to Indelix.</div></div>
  <span class="badge">● zero-backend</span>
</header>
<section class="noprint">
  <h1>Verify the evidence <em>without trusting anyone</em> — not the company, not us.</h1>
  <p class="lead">Drop an <b>.indelix.json</b> bundle, point at any node of the ledger, and this page recomputes every chain hash, Merkle proof, tamper receipt and post-quantum seal itself.
  It then pre-fills the BSA 2023 s.63(4) certificate with the bundle's SHA-256. A human party and a human expert sign.</p>
  <div class="steps">
    <div class="glass card">
      <div class="lbl"><span class="num">1</span>Evidence bundle</div>
      <label class="drop" id="drop"><input type="file" id="file" accept=".json,application/json" hidden />
        <div id="dropText"><b>Drop the .indelix.json here</b><br/>or click to choose a file</div></label>
      <div class="meta" id="bmeta"></div>
    </div>
    <div class="glass card">
      <div class="lbl"><span class="num">2</span>Ledger RPC (any validator)</div>
      <input type="text" id="rpc" value="http://localhost:8545" spellcheck="false" />
      <div class="meta" id="rmeta">The verifier only reads public state: epochs, events, code.</div>
    </div>
    <div style="display:flex"><button class="btn" id="go" disabled>Verify ⟶</button></div>
  </div>
  <div class="err" id="err"></div>
</section>
<section id="out"></section>
<div class="foot noprint">Indelix court verifier 1.0 · RFC 9162 Merkle · keccak256 chain hashes · ML-DSA-44 (FIPS 204) via @noble/post-quantum · ethers v6</div>`;

async function load(file) {
  $('#err').textContent = '';
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    state.raw = buf;
    state.sha = await sha256Hex(buf);
    state.bundle = JSON.parse(new TextDecoder().decode(buf));
    const b = state.bundle;
    if (b.chain?.rpcHint) $('#rpc').value = b.chain.rpcHint;
    $('#dropText').innerHTML = `<b>${esc(file.name)}</b><br/>${(buf.length / 1024).toFixed(1)} KB · node ${esc(b.node?.id)} · epochs ${b.range?.fromEpoch}–${b.range?.toEpoch}`;
    $('#bmeta').innerHTML = `SHA-256 <span class="hash">${state.sha}</span>`;
    $('#go').disabled = false;
  } catch (e) {
    $('#err').textContent = `Could not read the bundle: ${e.message}`;
  }
}
$('#file').addEventListener('change', (e) => e.target.files[0] && load(e.target.files[0]));
const drop = $('#drop');
['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (e) => e.dataTransfer.files[0] && load(e.dataTransfer.files[0]));

function checkRow(c) {
  const cls = c.ok && !c.warn ? 'ok' : c.warn ? 'warn' : 'bad';
  const ic = c.ok && !c.warn ? '✓' : c.warn ? '!' : '✗';
  return `<div class="check ${cls}"><div class="ic">${ic}</div><div><div class="t">${esc(c.title)}</div><div class="d">${esc(c.detail)}</div></div></div>`;
}

$('#go').addEventListener('click', async () => {
  const go = $('#go');
  go.disabled = true;
  go.innerHTML = '<span class="spin"></span>Verifying…';
  $('#err').textContent = '';
  $('#out').innerHTML = `<div class="results"><div class="glass sec" id="checks"><h3>Independent checks</h3></div><div id="side"></div></div>`;
  try {
    const R = await verifyBundle(state.bundle, $('#rpc').value.trim(), (c) => $('#checks').insertAdjacentHTML('beforeend', checkRow(c)));
    state.result = R;
    render(R);
  } catch (e) {
    $('#err').textContent = `Verification could not run: ${e.message}\n(Is the ledger reachable at ${$('#rpc').value}? The verifier needs read access to any validator.)`;
  }
  go.disabled = false;
  go.textContent = 'Verify again ⟶';
});

function render(R) {
  const b = state.bundle;
  const passed = R.checks.filter((c) => c.ok || c.warn).length;
  $('#side').innerHTML = `
  <div class="glass verdict">
    <div class="stamp ${R.ok ? '' : 'fail'}">${R.ok ? 'VERIFIED' : 'FAILED'}<br/><span style="font-size:10px">${passed}/${R.checks.length}</span></div>
    <div><div style="font-size:18px;font-weight:800">${R.ok ? 'The evidence is authentic.' : 'The evidence does NOT verify.'}</div>
    <div style="color:var(--text2);font-size:13px;margin-top:4px">${R.ok ? 'Every claim below is backed by data anchored on a ledger the producing company cannot rewrite.' : 'At least one claim disagrees with the ledger — see the red checks.'}</div>
    <div class="meta">bundle SHA-256 <span class="hash">${state.sha}</span></div></div>
  </div>
  <div class="glass sec"><h3>Tamper receipts (${R.receipts.length})</h3>
    ${R.receipts.slice(0, 30).map((r) => `<div class="rc"><span class="chip ${r.inclusion && r.event ? 'ok' : 'bad'}">${r.inclusion && r.event ? 'proven ✓' : 'unproven'}</span><span class="chip">${esc(r.kind)}</span>${r.simulated ? '<span class="chip">SIMULATED</span>' : ''}<b>${esc(r.title)}</b>
      ${r.command ? `<div class="cmd">${esc(r.user || 'root')}${r.tty && r.tty !== '(none)' ? ' on ' + esc(r.tty) : ''} $ ${esc(r.command)}</div>` : r.path ? `<div class="cmd">${esc(r.path)}</div>` : ''}
      <div class="m">witness ${esc(r.node)} · epoch ${r.epoch} · ${r.event ? `TamperReceipt in block #${r.event.block} · tx ${esc(r.event.tx.slice(0, 14))}…` : 'no on-chain event'} · MITRE ${esc(r.mitre)}${r.erasedLines ? ` · ${r.erasedLines} erased lines restored` : ''}</div></div>`).join('') || '<div class="d">No receipts in this range.</div>'}
  </div>`;
  const disclosed = b.disclosed || [];
  const findings = (R.findings || []).slice(0, 40);
  $('#out').insertAdjacentHTML('beforeend', `
  <div class="glass sec"><h3>Findings & restored originals (${R.findings.length})</h3>
    ${findings.map((f) => {
      const d = f.disclosedIndex != null ? disclosed[f.disclosedIndex] : null;
      const proof = d ? (d._ok ? '<span class="chip ok">original proven in anchored root ✓</span>' : '<span class="chip bad">proof failed</span>') : '';
      return `<div style="margin-bottom:10px"><span class="chip">${esc(f.type)}</span><span class="chip">epoch ${f.epoch}</span>${proof}<span style="color:var(--text3);font-size:12.5px">${esc(f.detail)}</span>
        ${f.original || f.found || f.lines ? `<div class="diff">${f.original ? `<div class="add">+ ${esc(f.original)}</div>` : ''}${f.found ? `<div class="del">- ${esc(f.found)}</div>` : ''}${(f.lines || []).slice(0, 8).map((l) => `<div class="add">+ ${esc(l)}</div>`).join('')}</div>` : ''}</div>`;
    }).join('') || '<div class="d">No findings: the host store matched the ledger for every epoch.</div>'}
  </div>
  <div class="results">
    <div class="glass sec"><h3>Blind periods (on-chain)</h3>
      ${(R.silenceEnded || []).map((s) => `<div class="meta">silent ${ts(s.from)} → ${ts(s.to)} · ${s.to - s.from}s</div>`).join('') || ''}
      ${R.silence.map((s) => `<div class="meta">SilenceBreach recorded by ${esc(s.reporter.slice(0, 12))}… at ${ts(s.detectedAt)} (last seen ${ts(s.lastSeen)})</div>`).join('') || '<div class="meta">none</div>'}
      <h3 style="margin-top:14px">Two-witness alerts</h3>${R.correlations.map((c) => `<div class="meta">${esc(c.kind)} · epoch ${c.epoch} · evidence ${esc(c.evidence.slice(0, 18))}…</div>`).join('') || '<div class="meta">none</div>'}
      <h3 style="margin-top:14px">Clock skew</h3>${R.skews.slice(0, 6).map((s) => `<div class="meta">epoch ${s.epoch}: host ${ts(s.host)} vs consensus ${ts(s.block)} (Δ ${s.host - s.block}s)</div>`).join('') || '<div class="meta">none</div>'}
    </div>
    <div class="glass sec"><h3>Post-quantum seals (ML-DSA-44)</h3>
      ${R.pq.slice(-12).map((p) => `<div class="meta"><span class="chip ${p.sigOk && p.evOk ? 'ok' : 'bad'}">${p.sigOk && p.evOk ? '✓' : '✗'}</span>epochs ${p.from}–${p.to} · signature ${p.sigOk ? 'valid' : 'INVALID'} · on-chain hash ${p.evOk ? 'matches' : 'missing'}</div>`).join('') || '<div class="meta">none in range</div>'}
      ${R.late.length ? `<h3 style="margin-top:14px">Late epochs</h3><div class="meta">${R.late.length} epoch(s) anchored >5 s after sealing (e.g. network cut). LATE — needs auditor check with escrowed keys.</div>` : ''}
    </div>
  </div>
  <div class="glass sec"><div style="display:flex;align-items:center;gap:10px" class="noprint"><h3 style="margin:0">BSA 2023 s.63(4) certificate — pre-filled</h3><button class="btn ghost" style="margin-left:auto" onclick="window.print()">Print / save PDF</button></div>
    <div class="doc">
      <h2>CERTIFICATE UNDER SECTION 63(4)(c) OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023</h2>
      <div style="text-align:center;font-size:12px;margin-bottom:14px">Part A — to be filled by the party</div>
      <p>I, <span class="blank"></span>, son/daughter/spouse of <span class="blank"></span>, residing at <span class="blank"></span>, employed as <span class="blank"></span>, do hereby solemnly affirm:</p>
      <p>I have produced the electronic record <span class="fill">Indelix evidence bundle — host ${esc(b.node.id)}, epochs ${b.range.fromEpoch}–${b.range.toEpoch}</span> obtained from the following source: <b>Server</b> — <span class="fill">${esc(b.node.id)} (${esc(b.node.role || '')}); ledger contract ${esc(b.chain.contract)}, chainId ${b.chain.chainId}</span>.</p>
      <p>Identifier: <span class="fill">nodeId ${esc(b.node.nodeIdBytes32)}</span> · Make &amp; model: <span class="blank"></span> · Serial: <span class="blank"></span></p>
      <p>The device was under the lawful control of the deponent's organisation during the relevant period.</p>
      <p>Hash value of the electronic record, algorithm <b>SHA-256</b>: <span class="fill">${state.sha}</span></p>
      <p>Place: <span class="blank"></span> Date: <span class="blank"></span> Signature: <span class="blank"></span></p>
      <div style="text-align:center;font-size:12px;margin:18px 0 8px">Part B — to be filled by the expert</div>
      <p>I, <span class="blank"></span>, examined the record. Independent verification with the Indelix court verifier against the ledger (RPC <span class="fill">${esc($('#rpc').value)}</span>) on <span class="fill">${new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })} IST</span>: <b>${R.ok ? 'all checks passed' : 'verification FAILED'}</b> (${passed}/${R.checks.length}).</p>
      <p>Hash value (SHA-256): <span class="fill">${state.sha}</span></p>
      <p>Place: <span class="blank"></span> Date: <span class="blank"></span> Signature: <span class="blank"></span></p>
      <p style="font-size:11px;color:#6b6352;font-style:italic">Pre-filled by software; humans sign. The Supreme Court declined to strike down s.63(4) (Pune Bar Association v. Union of India, 22 May 2026) — not a final authoritative ruling.</p>
    </div>
  </div>
  ${certinDraft(R, b)}`);
}

// CERT-In Directions 28.04.2022 — Annexure I (incidents to be reported within 6 hours)
const ANNEX_I = [
  'Targeted scanning/probing of critical networks/systems', 'Compromise of critical systems/information', 'Unauthorised access of IT systems/data',
  'Defacement of website or intrusion into a website and unauthorised changes', 'Malicious code attacks', 'Attack on servers such as Database, Mail and DNS and network devices such as Routers',
  'Identity Theft, spoofing and phishing attacks', 'Denial of Service (DoS) and Distributed Denial of Service (DDoS) attacks',
  'Attacks on Critical infrastructure, SCADA and operational technology systems and Wireless networks', 'Attacks on Application such as E-Governance, E-Commerce etc.',
  'Data Breach', 'Data Leak', 'Attacks on Internet of Things (IoT) devices and associated systems, networks, software, servers', 'Attacks or incident affecting Digital Payment systems',
  'Attacks through Malicious mobile Apps', 'Fake mobile Apps', 'Unauthorised access to social media accounts',
  'Attacks or malicious/suspicious activities affecting Cloud computing systems/servers/software/applications',
  'Attacks or malicious/suspicious activities affecting systems related to Big Data, Block chain, virtual assets, Robotics, 3D/4D Printing, Drones',
  'Attacks or malicious/suspicious activities affecting systems related to Artificial Intelligence and Machine Learning',
];

function certinDraft(R, b) {
  const tamper = R.receipts.some((r) => r.kind !== 'MAINTENANCE');
  const selected = new Set(tamper ? ['Unauthorised access of IT systems/data', 'Compromise of critical systems/information'] : []);
  if (R.correlations.length) selected.add('Identity Theft, spoofing and phishing attacks');
  const ips = new Set();
  const scan = (t) => (String(t || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).forEach((ip) => { if (!/^(10\.|127\.|0\.|192\.168\.)/.test(ip)) ips.add(ip); });
  R.receipts.forEach((r) => scan(r.command));
  (R.findings || []).forEach((f) => { scan(f.original); (f.lines || []).forEach(scan); });
  const mitre = [...new Set(R.receipts.map((r) => r.mitre).filter(Boolean))];
  const deadline = R.firstNoticed ? R.firstNoticed + 6 * 3600 : null;
  return `
  <div class="glass sec"><div style="display:flex;align-items:center;gap:10px" class="noprint"><h3 style="margin:0">CERT-In incident report — draft</h3></div>
    <div class="doc">
      <h2>CERT-In INCIDENT REPORT — DRAFT</h2>
      <div style="text-align:center;font-size:12px;margin-bottom:14px">Pre-filled from the verified bundle and the ledger · review before sending to incident@cert-in.org.in</div>
      <p><b>Time first noticed (consensus time, from the ledger):</b> <span class="fill">${ts(R.firstNoticed)}</span> &nbsp; <b>Report due by:</b> <span class="fill">${ts(deadline)}</span></p>
      <p><b>Organisation:</b> <span class="blank"></span> &nbsp; <b>Contact:</b> <span class="blank"></span> &nbsp; <b>Email / phone:</b> <span class="blank"></span></p>
      <p><b>Type of incident (Annexure I):</b></p>
      <div style="columns:2;font-size:12px;margin-bottom:12px">${ANNEX_I.map((t) => `<div>${selected.has(t) ? '☑' : '☐'} ${esc(t)}</div>`).join('')}</div>
      <p><b>Systems affected:</b> <span class="fill">${esc(b.node.id)} — ${esc(b.node.role || 'server')}</span> · Location: India · IP: <span class="blank"></span></p>
      <p><b>Indicators:</b> IP addresses <span class="fill">${[...ips].join(', ') || '—'}</span> · MITRE ATT&amp;CK <span class="fill">${esc(mitre.join('; ') || '—')}</span></p>
      <p><b>Commands observed (sealed off-host receipts):</b></p>
      <div style="font-family:var(--mono);font-size:11px;background:#efe8d6;padding:8px;border-radius:4px">
        ${R.receipts.filter((r) => r.command).slice(0, 15).map((r) => `<div>${ts(r.event?.ts)} · ${esc(r.user || 'root')} $ ${esc(r.command)} — ${esc(r.kind)}</div>`).join('') || '—'}
      </div>
      <p><b>Blind periods:</b> ${R.silence.length} · <b>Two-witness alerts:</b> ${R.correlations.length} · <b>Logs preserved:</b> sealed per second, anchored on a multi-organisation ledger, encrypted copies in an append-only vault (180-day retention).</p>
      <p><b>Actions taken:</b> <span class="blank" style="min-width:420px"></span></p>
    </div>
  </div>`;
}
