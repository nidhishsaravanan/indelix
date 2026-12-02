// Browser-side re-implementation of the Indelix leaf + RFC 9162 inclusion check (WebCrypto SHA-256).
const enc = new TextEncoder();
export const hex2b = (h) => {
  h = h.startsWith('0x') ? h.slice(2) : h;
  const o = new Uint8Array(h.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
  return o;
};
export const b2hex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

export function canonical(r) {
  const o = { line: r.line, node: r.node, ntp_off: r.ntp_off, rk: r.rk ?? null, seq: r.seq, src: r.src, ts: r.ts };
  return JSON.stringify(o);
}

export async function leafOf(r) {
  return sha256(cat(new Uint8Array([0]), hex2b(r.salt), enc.encode(canonical(r))));
}

/** RFC 9162 §2.1.3.2 — returns the trace of intermediate hashes for visualisation. */
export async function verifyInclusion(leaf, index, size, proof, root) {
  let fn = index, sn = size - 1, r = leaf;
  const trace = [b2hex(r)];
  for (const ph of proof) {
    const p = hex2b(ph);
    if (sn === 0) return { ok: false, trace };
    if (fn & 1 || fn === sn) {
      r = await sha256(cat(new Uint8Array([1]), p, r));
      while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = await sha256(cat(new Uint8Array([1]), r, p));
    }
    fn >>= 1; sn >>= 1;
    trace.push(b2hex(r));
  }
  return { ok: sn === 0 && b2hex(r) === root.toLowerCase(), trace, computed: b2hex(r) };
}
