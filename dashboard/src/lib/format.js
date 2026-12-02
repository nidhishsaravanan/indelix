export const short = (h, n = 6) => (!h ? '—' : h.length <= n * 2 + 3 ? h : `${h.slice(0, n + 2)}…${h.slice(-n)}`);

export const nf = new Intl.NumberFormat('en-IN');
export const num = (x) => (x === null || x === undefined ? '—' : nf.format(x));

export const timeOf = (sec) =>
  sec ? new Date(sec * 1000).toLocaleTimeString('en-IN', { hour12: false, timeZone: 'Asia/Kolkata' }) : '—';

export const timeMs = (ms) => {
  if (!ms) return '—';
  const d = new Date(ms);
  return `${d.toLocaleTimeString('en-IN', { hour12: false, timeZone: 'Asia/Kolkata' })}.${String(d.getMilliseconds()).padStart(3, '0')}`;
};

export const dateTime = (sec) =>
  sec ? new Date(sec * 1000).toLocaleString('en-IN', { hour12: false, timeZone: 'Asia/Kolkata' }) + ' IST' : '—';

export const ago = (sec) => {
  if (!sec) return '—';
  const d = Math.max(0, Date.now() / 1000 - sec);
  if (d < 2) return 'just now';
  if (d < 60) return `${Math.floor(d)}s ago`;
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  return `${Math.floor(d / 3600)}h ago`;
};

export const hms = (s) => {
  s = Math.max(0, Math.floor(s));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(x).padStart(2, '0')}`;
};

export const KIND_COLOR = {
  LOG_DELETE: 'crimson', LOG_TRUNCATE: 'crimson', LOG_EDIT: 'crimson', JOURNAL_PURGE: 'crimson',
  HISTORY_CLEAR: 'amber', LOGGER_KILL: 'crimson', TELEMETRY_BLOCK: 'amber', CLOCK_CHANGE: 'gold',
  SENSOR_DISABLE: 'crimson', MAINTENANCE: 'dim',
};

export const KIND_EMOJI = {
  LOG_DELETE: '🗑️', LOG_TRUNCATE: '✂️', LOG_EDIT: '✏️', JOURNAL_PURGE: '🧹', HISTORY_CLEAR: '🕳️', LOGGER_KILL: '🔪',
  TELEMETRY_BLOCK: '🚧', CLOCK_CHANGE: '⏱️', SENSOR_DISABLE: '🙈', MAINTENANCE: '🛠️',
};

export const STATUS_META = {
  VALID: { c: 'var(--mint)', label: 'Valid', chip: 'mint' },
  RESTORED: { c: 'var(--blue)', label: 'Restored from vault', chip: 'blue' },
  TAMPERED: { c: 'var(--crimson)', label: 'Tampered', chip: 'crimson' },
  DELETED_UNRECOVERABLE: { c: '#8e0f3a', label: 'Deleted', chip: 'crimson' },
  PENDING: { c: 'var(--text-3)', label: 'Verifying', chip: 'dim' },
};

export const NODE_META = {
  'victim-01': { color: 'var(--crimson)', hex: '#ff3d71', icon: 'server', short: 'Victim' },
  'gateway-01': { color: 'var(--cyan)', hex: '#109fbe', icon: 'globe', short: 'Gateway' },
  'collector-01': { color: 'var(--amber)', hex: '#c97d17', icon: 'radar', short: 'Collector' },
};

export const copy = (t) => navigator.clipboard?.writeText(t).catch(() => {});
