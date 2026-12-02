import { Archive, ArrowRight, Boxes, FileCode2, KeyRound, Lock } from 'lucide-react';
import { useState } from 'react';
import { Chip, Hash, PageHead, Panel } from '../components/ui';
import { usePoll } from '../lib/api';
import { short, timeOf } from '../lib/format';

const NODES = [['victim-01', 'Victim server'], ['gateway-01', 'Gateway'], ['collector-01', 'Collector']];
const EVENT = {
  Anchored: ['accent', 'fingerprint'], TamperReceipt: ['warn', 'tamper receipt'], SilenceBreach: ['bad', 'silence recorded'],
  SilenceEnded: ['ok', 'silence ended'], CorrelationAlert: ['bad', 'ghost session'], ClockSkew: ['warn', 'clock skew'],
  NodeRegistered: ['info', 'node registered'], NodeReset: ['warn', 'key reset'],
};
export default function Blockchain({ onPick }) {
  const d = usePoll('/api/ledger', 2000);
  const [node, setNode] = useState('victim-01');
  if (!d) return <div className="empty">Reading the ledger…</div>;
  const chain = d.chains[node] || [];
  const v = d.vault || {};

  return (
    <>
      <PageHead title="Blockchain ledger"
        desc="Every second, each server writes a 32-byte fingerprint of its logs here. The smart contract refuses gaps, forks and rewrites — so nobody, not even the company, can change history." />

      <div className="grid cols-3" style={{ marginBottom: 16 }}>
        <Panel>
          <div className="row" style={{ marginBottom: 8 }}><Boxes size={18} color="var(--accent-2)" /><b>Network</b></div>
          <div className="kpi">Block #{d.head.toLocaleString()}</div>
          <p className="faint small" style={{ margin: '4px 0 0' }}>Local EVM blockchain (chain {d.chainId}) — demo runs one node. In production the validators are separate organisations: the company, its auditor and a CERT-In-empanelled firm.</p>
        </Panel>
        <Panel>
          <div className="row" style={{ marginBottom: 8 }}><FileCode2 size={18} color="var(--accent-2)" /><b>Smart contract</b></div>
          <div><Hash value={d.contract} n={10} /></div>
          <p className="faint small" style={{ margin: '6px 0 0' }}>IndelixLedger.sol · {d.counts.anchors.toLocaleString()} fingerprints · {d.counts.receipts} tamper receipts · {d.counts.silences} silences · {d.counts.ghosts} ghost sessions recorded</p>
        </Panel>
        <Panel>
          <div className="row" style={{ marginBottom: 8 }}><Archive size={18} color="var(--collector)" /><b>Off-host backup vault</b></div>
          <div className="kpi">{(v.batches || 0).toLocaleString()} <span className="faint small" style={{ fontWeight: 400 }}>encrypted copies</span></div>
          <p className="faint small" style={{ margin: '4px 0 0' }}>No delete option at all · {v.rejected || 0} delete/overwrite attempts refused · keeps logs <b>{v.retentionDays || 180} days</b> (CERT-In) · stays in India</p>
        </Panel>
      </div>

      <Panel title="The hash chain" sub="Each card is one sealed second. Its fingerprint includes the previous one — change any second and every later link breaks. Click a card to verify it in your browser."
        right={<div className="tabs">{NODES.map(([id, label]) => <button key={id} className={node === id ? 'on' : ''} onClick={() => setNode(id)}>{label}</button>)}</div>}>
        <div className="chain">
          {chain.map((b, i) => (
            <div key={b.epoch} style={{ display: 'flex' }}>
              {i > 0 && <div className="link"><ArrowRight size={16} style={{ position: 'relative', background: 'transparent' }} /></div>}
              <div className={`blk ${b.status === 'TAMPERED' ? 'bad' : ''} ${b.receipts ? 'rc' : ''}`} onClick={() => onPick(node, b.epoch)}>
                <div className="row" style={{ marginBottom: 6 }}>
                  <b>Second #{b.epoch}</b>
                  <div className="grow" />
                  {b.receipts > 0 ? <Chip tone="warn">receipt</Chip> : <Chip tone={b.status === 'VALID' ? 'ok' : b.status === 'RESTORED' ? 'info' : 'bad'}>{b.status === 'VALID' ? 'verified' : b.status.toLowerCase()}</Chip>}
                </div>
                <div className="h">fingerprint <b>{short(b.root, 5)}</b></div>
                <div className="h">links to <b>{short(b.prevChainHash, 5)}</b></div>
                <div className="h">chain hash <b>{short(b.chainHash, 5)}</b></div>
                <div className="row small faint" style={{ marginTop: 8, gap: 6 }}><KeyRound size={12} /> sealing key destroyed</div>
                <div className="small faint">{b.count} line(s) · block #{b.block} · {timeOf(b.blockTs)}</div>
              </div>
            </div>
          ))}
        </div>
      </Panel>

      <div style={{ marginTop: 16 }}>
        <Panel title="Recent blocks" sub="What was written to the blockchain, block by block">
          <div style={{ maxHeight: 420, overflowY: 'auto' }}>
            {d.blocks.map((b) => (
              <div key={b.block} className="blockrow">
                <span className="mono" style={{ color: 'var(--accent-2)', width: 64 }}>#{b.block}</span>
                <span className="faint" style={{ width: 70 }}>{timeOf(b.ts)}</span>
                {b.items.map((it, k) => {
                  const [tone, label] = EVENT[it.type] || ['', it.type];
                  return <Chip key={k} tone={tone}>{it.node?.replace('-01', '')} · {it.type === 'TamperReceipt' ? it.title.toLowerCase() : label}{it.epoch ? ` #${it.epoch}` : ''}</Chip>;
                })}
              </div>
            ))}
          </div>
          <div className="row small faint" style={{ marginTop: 10, gap: 6 }}><Lock size={12} /> Only fingerprints are stored on-chain — never the log text.</div>
        </Panel>
      </div>
    </>
  );
}
