import { Timer } from 'lucide-react';
import { useEffect, useState } from 'react';
import { dateTime, hms } from '../lib/format';

/** CERT-In Directions 2022: report within 6 hours. Starts at the first on-chain evidence (consensus time). */
export default function CertinClock({ certin }) {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    if (!certin?.started) return undefined;
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, [certin?.started]);
  if (!certin?.started) {
    return (
      <div className="row" style={{ gap: 12 }}>
        <Timer size={20} color="var(--text-3)" />
        <div><b>Not running</b><div className="faint small">Starts automatically at the first on-chain evidence of an incident.</div></div>
      </div>
    );
  }
  return (
    <div className="row" style={{ gap: 12 }}>
      <Timer size={20} color="var(--warn)" />
      <div>
        <div style={{ fontSize: 22, fontWeight: 600, fontFamily: 'var(--mono)', color: 'var(--warn)' }}>{hms(certin.deadline - now)}</div>
        <div className="faint small">left to report · noticed {dateTime(certin.noticedAt)} (ledger time) · trigger: {certin.trigger}</div>
      </div>
    </div>
  );
}
