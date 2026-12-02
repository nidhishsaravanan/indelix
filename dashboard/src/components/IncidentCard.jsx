import { RotateCcw, ShieldAlert } from 'lucide-react';
import { timeMs } from '../lib/format';
import { Chip } from './ui';

/** One attacker action: what happened, who did it, and whether erased content was restored. */
export default function IncidentCard({ inc, onClick }) {
  return (
    <div className="receipt bad" style={{ cursor: onClick ? 'pointer' : 'default' }} onClick={onClick}>
      <div className="t">
        <ShieldAlert size={15} color="#fb7185" />
        <span>{inc.headline}</span>
        <div className="grow" />
        <span className="faint small" style={{ fontWeight: 400 }}>{timeMs(inc.startMs).slice(0, 8)}</span>
      </div>
      {inc.who
        ? <div className="cmd clamp" title={inc.who.command}>{inc.who.user} $ {inc.who.command}</div>
        : <div className="cmd effect">{inc.note || "detected by the server's own sensor and the ledger"}</div>}
      <div className="row wrap" style={{ gap: 6, marginTop: 8 }}>
        <span className="faint small">{inc.receiptIds?.length ?? inc.receipts?.length} receipt(s) · {inc.witnesses.length} witness{inc.witnesses.length > 1 ? 'es' : ''}</span>
        <div className="grow" />
        {inc.erasedLines > 0 && <Chip tone="info"><RotateCcw size={11} /> {inc.erasedLines.toLocaleString()} lines restored</Chip>}
      </div>
    </div>
  );
}
