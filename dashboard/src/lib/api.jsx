import { createContext, useContext, useEffect, useRef, useState } from 'react';

export async function get(path) {
  const r = await fetch(path, { cache: 'no-store' });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
}

export async function post(path) {
  const r = await fetch(path, { method: 'POST' });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json();
}

/** Poll an endpoint every `ms`. */
export function usePoll(path, ms = 2000) {
  const [data, setData] = useState(null);
  useEffect(() => {
    if (!path) return undefined;
    let alive = true, t;
    const tick = async () => {
      try { const d = await get(path); if (alive) setData(d); } catch { /* keep last value */ }
      if (alive) t = setTimeout(tick, ms);
    };
    tick();
    return () => { alive = false; clearTimeout(t); };
  }, [path, ms]);
  return data;
}

const Ctx = createContext(null);

/** Live state from /api/state (1 Hz). Raises ONE toast when a new tamper receipt or critical alert arrives. */
export function LiveProvider({ children }) {
  const [state, setState] = useState(null);
  const [online, setOnline] = useState(true);
  const [toast, setToast] = useState(null);
  const seen = useRef({ ids: new Set(), boot: true });

  useEffect(() => {
    let alive = true, t, hide;
    const tick = async () => {
      try {
        const s = await get('/api/state');
        if (!alive) return;
        setOnline(true);
        const S = seen.current;
        let fresh = null;
        for (const r of s.receipts || []) {
          if (!S.ids.has(r.id)) { S.ids.add(r.id); if (r.kind !== 'MAINTENANCE') fresh = fresh || { title: r.title, text: r.command || r.path || '' }; }
        }
        for (const a of s.alerts || []) {
          const k = `${a.event}-${a.block || a.ts}-${a.node}`;
          if (!S.ids.has(k)) { S.ids.add(k); if (a.severity === 'critical') fresh = fresh || { title: a.title, text: a.text }; }
        }
        if (fresh && !S.boot) {
          setToast(fresh);
          clearTimeout(hide);
          hide = setTimeout(() => setToast(null), 5000);
        }
        S.boot = false;
        setState(s);
      } catch {
        if (alive) setOnline(false);
      }
      if (alive) t = setTimeout(tick, 1000);
    };
    tick();
    return () => { alive = false; clearTimeout(t); clearTimeout(hide); };
  }, []);

  return <Ctx.Provider value={{ state, online, toast, setToast }}>{children}</Ctx.Provider>;
}

export const useLive = () => useContext(Ctx);
