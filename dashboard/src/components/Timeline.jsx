// Evidence timeline: one square = one second of one server's logs, sealed and anchored on the ledger.
const COLOR = { VALID: '#34d399', RESTORED: '#60a5fa', TAMPERED: '#f43f5e', DELETED_UNRECOVERABLE: '#9f1239', PENDING: '#3b4060' };
const NAMES = { 'victim-01': ['Victim server', 'attacker has root'], 'gateway-01': ['Gateway', 'network witness'], 'collector-01': ['Collector', 'off-host commands'] };

export default function Timeline({ epochs = {}, nodes = [], onPick, max = 64 }) {
  const live = Object.fromEntries(nodes.map((n) => [n.name, n]));
  return (
    <div>
      <div className="tl">
        {Object.keys(NAMES).filter((n) => epochs[n]).map((node) => {
          const silent = live[node]?.silent;
          return (
            <div className="tl-row" key={node}>
              <div className="tl-name">{NAMES[node][0]}<small>{silent ? <span style={{ color: '#fb7185' }}>silent — on record</span> : NAMES[node][1]}</small></div>
              <div className="tl-track">
                {epochs[node].slice(-max).map((c) => c.type === 'gap' ? (
                  <div key={`g${c.from}`} className="gap" style={{ width: Math.min(80, 12 + c.seconds * 2) }} title={`No heartbeat for ${c.seconds}s — recorded on-chain`}>{c.seconds}s</div>
                ) : (
                  <button key={c.epoch} className={`cell ${c.count === 0 && c.status === 'VALID' ? 'hb' : ''} ${c.receipts ? 'rc' : ''} ${c.late ? 'late' : ''}`}
                    style={{ background: COLOR[c.status] || COLOR.PENDING }} onClick={() => onPick?.(node, c.epoch)}
                    title={`Second #${c.epoch} · ${c.count} line(s) · ${c.status.toLowerCase()}${c.late ? ` · anchored late (${c.lateStatus})` : ''}${c.receipts ? ' · tamper receipt' : ''} — click to verify`} />
                ))}
              </div>
            </div>
          );
        })}
      </div>
      <div className="legend">
        <span><i style={{ background: COLOR.VALID }} />verified</span>
        <span><i style={{ background: COLOR.RESTORED }} />deleted on host, restored from vault</span>
        <span><i style={{ background: COLOR.TAMPERED }} />tampered</span>
        <span><i style={{ background: '#fbbf24' }} />tamper receipt</span>
        <span><i style={{ border: '1px dashed #f43f5e' }} />silence</span>
      </div>
    </div>
  );
}
