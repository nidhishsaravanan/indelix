import { RotateCcw, ShieldAlert } from 'lucide-react';
import { timeOf } from '../lib/format';
import { Chip } from './ui';

const WITNESS = { 'collector-01': 'Off-host collector', 'victim-01': 'Victim sensor', 'gateway-01': 'Gateway sensor' };
// sensor event codes → plain words
export const EFFECT = {
  DELETED: 'file deleted', TRUNCATED: 'file truncated', REPLACED: 'file replaced with an edited copy', MODIFIED_IN_PLACE: 'file modified in place',
  ROTATED: 'file rotated', CLOCK_OFFSET_SIMULATED: 'clock moved (simulated)', IN_DELETE: 'files deleted in', IN_DELETE_SELF: 'folder deleted',
  'IN_DELETE|DELETE_SELF': 'folder deleted', IN_MOVED_FROM: 'files moved out of', 'IN_DELETE|MOVED_FROM': 'files deleted in', IN_TRUNCATE: 'file truncated',
  IN_MODIFY: 'file modified',
};
const effectText = (e) => EFFECT[e] || (e || '').replace(/^IN_/, '').replace(/[_|]/g, ' ').toLowerCase();

/** One tamper receipt: what happened, who did it (command witness) or what changed (file witness), restore status. */
export default function ReceiptCard({ r, compact = false, onRestore }) {
  const rs = r.restore;
  return (
    <div className="receipt bad">
      <div className="t">
        <ShieldAlert size={15} color="#fb7185" />
        <span>{r.title}</span>
        {r.simulated && <span className="sim">SIMULATED</span>}
        <div className="grow" />
        <span className="faint small" style={{ fontWeight: 400 }}>{timeOf(r.blockTs)}</span>
      </div>
      {r.command ? (
        <div className={`cmd ${compact ? 'clamp' : ''}`} title={r.command}>{r.user || 'root'}{r.tty && r.tty !== '(none)' ? `@${r.tty}` : ''} $ {r.command}</div>
      ) : (r.path || r.effect) && (
        <div className="cmd effect">{r.effect ? `${effectText(r.effect)}: ` : ''}{r.path}{r.detail?.files > 1 ? ` (${r.detail.files} files)` : ''}</div>
      )}
      {!compact && (
        <div className="meta">
          <span>witness <b>{WITNESS[r.witness] || r.witness}</b></span>
          {r.pid && <span>pid <b>{r.pid}</b> · ppid <b>{r.ppid}</b></span>}
          <span>on-chain block <b>#{r.block}</b></span>
          {r.mitre && <span>MITRE <b>{r.mitre}</b></span>}
        </div>
      )}
      {rs?.erased > 0 && (
        <div className="row wrap" style={{ marginTop: 8, gap: 8 }}>
          <Chip tone="info"><RotateCcw size={12} /> {rs.erased.toLocaleString()} erased line{rs.erased > 1 ? 's' : ''} restored from vault</Chip>
          {rs.verifiedAgainstChain && <Chip tone="ok">matches on-chain roots</Chip>}
          {onRestore && <button className="btn ghost sm" onClick={() => onRestore(r)}>view lines</button>}
        </div>
      )}
    </div>
  );
}
