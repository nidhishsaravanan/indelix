import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { copy, short } from '../lib/format';

export function Panel({ title, sub, right, children, className = '', style }) {
  return (
    <section className={`panel ${className}`} style={style}>
      {(title || right) && (
        <div className="panel-head">
          <div>
            {title && <h2>{title}</h2>}
            {sub && <p>{sub}</p>}
          </div>
          <div className="grow" />
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

export function PageHead({ title, desc, right }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {desc && <p>{desc}</p>}
      </div>
      <div className="grow" />
      {right}
    </div>
  );
}

export function Hash({ value, n = 8 }) {
  const [ok, setOk] = useState(false);
  if (!value) return <span className="faint">—</span>;
  return (
    <span className="hash" title={value} onClick={() => { copy(value); setOk(true); setTimeout(() => setOk(false), 1000); }}>
      {short(value, n)} {ok ? <Check size={11} /> : <Copy size={11} style={{ opacity: 0.5 }} />}
    </span>
  );
}

export const Chip = ({ tone = '', children, ...p }) => <span className={`chip ${tone}`} {...p}>{children}</span>;
