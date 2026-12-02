// Indelix verification core for the court verifier — a clean re-implementation of indelix_core
// (README §10) in the browser. Must pass docs/test-vectors.json (verifier/test/vectors.test.mjs).
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
import { AbiCoder, keccak256, toUtf8Bytes } from 'ethers';

const enc = new TextEncoder();
export const hexToBytes = (h) => {
  h = h.startsWith('0x') ? h.slice(2) : h;
  const o = new Uint8Array(h.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
  return o;
};
export const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const hx = (b) => '0x' + bytesToHex(b);
export const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export const u64 = (x) => { const o = new Uint8Array(8); let v = BigInt(x); for (let i = 7; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n; } return o; };
export const H = (b) => sha256(b);
export const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export const nodeIdBytes32 = (name) => keccak256(toUtf8Bytes(name));

// ───────── key schedule (auditor tooling / vectors) ─────────
export const ratchet = (k, t) => hmac(sha256, k, concat(enc.encode('ratchet'), u64(t)));
export const sealKey = (k, t) => hmac(sha256, k, concat(enc.encode('seal'), u64(t)));
export const genesisCommit = (k0) => H(concat(enc.encode('INDELIX-GENESIS-v1'), k0));

// ───────── records ─────────
/** Compact JSON, sorted keys, over exactly the canonical fields (matches Python json.dumps(sort_keys, ensure_ascii=False)). */
export function canonical(r) {
  return JSON.stringify({ line: r.line, node: r.node, ntp_off: r.ntp_off, rk: r.rk ?? null, seq: r.seq, src: r.src, ts: r.ts });
}
export const leafHash = (saltHex, canon) => H(concat(new Uint8Array([0]), hexToBytes(saltHex), enc.encode(canon)));
export const recordLeaf = (r) => leafHash(r.salt, canonical(r));

// ───────── RFC 9162 Merkle ─────────
const node = (l, r) => H(concat(new Uint8Array([1]), l, r));
const split = (n) => { let k = 1; while (k << 1 < n) k <<= 1; return k; };
export function mth(leaves) {
  if (leaves.length === 0) return H(new Uint8Array());
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return node(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
export function verifyInclusion(leaf, index, size, proofHex, rootHex) {
  if (index >= size || size === 0) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const ph of proofHex) {
    const p = hexToBytes(ph);
    if (sn === 0) return false;
    if (fn & 1 || fn === sn) {
      r = node(p, r);
      while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = node(r, p);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && bytesToHex(r) === rootHex.replace(/^0x/, '').toLowerCase();
}

// ───────── chain hash (mirrors the contract) ─────────
const abi = AbiCoder.defaultAbiCoder();
export const chainHash = (prev, nodeId, epoch, root, count) =>
  keccak256(abi.encode(['bytes32', 'bytes32', 'uint64', 'bytes32', 'uint32'], [prev, nodeId, epoch, root, count]));

// ───────── post-quantum seal ─────────
export const pqStatement = (nodeName, from, to, chainHashToHex) =>
  H(concat(enc.encode('INDELIX-PQSEAL-v1'), enc.encode(nodeName), u64(from), u64(to), hexToBytes(chainHashToHex)));
export function verifyPq(pk, nodeName, from, to, chainHashToHex, sig) {
  try { return ml_dsa44.verify(pk, pqStatement(nodeName, from, to, chainHashToHex), sig); } catch { return false; }
}

export const KIND_NAMES = ['', 'LOG_DELETE', 'LOG_TRUNCATE', 'LOG_EDIT', 'JOURNAL_PURGE', 'HISTORY_CLEAR', 'LOGGER_KILL', 'TELEMETRY_BLOCK', 'CLOCK_CHANGE', 'SENSOR_DISABLE', 'MAINTENANCE'];
