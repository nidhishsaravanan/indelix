// Verification pipeline: bundle + public ledger → independent verdict. No Indelix server is contacted.
import { Contract, JsonRpcProvider, ZeroHash } from 'ethers';
import * as V from './core.js';

const EPOCH = 'tuple(bytes32 merkleRoot, uint32 count, bytes32 chainHash, uint64 hostTsSec, uint64 blockTs)';
const ABI = [
  'function getNode(bytes32) view returns (tuple(address signer, bytes32 genesisCommit, bytes32 pqPubKeyHash, bytes32 agentHash, uint64 lastEpoch, bytes32 lastChainHash, uint64 lastSeen, uint32 maxSilence, uint32 maxSkew, bool silent, uint64 silentSince, bool exists))',
  `function getEpoch(bytes32, uint64) view returns (${EPOCH})`,
  `function getEpochRange(bytes32, uint64, uint64) view returns (${EPOCH}[])`,
  'event TamperReceipt(bytes32 indexed nodeId, uint64 indexed epoch, bytes32 receiptLeaf, uint8 kind)',
  'event SilenceBreach(bytes32 indexed nodeId, uint64 lastSeen, uint64 detectedAt, address reporter)',
  'event SilenceEnded(bytes32 indexed nodeId, uint64 silentSince, uint64 resumedAt)',
  'event CorrelationAlert(bytes32 indexed nodeId, uint64 epoch, bytes32 evidenceHash, string kind)',
  'event ClockSkew(bytes32 indexed nodeId, uint64 indexed epoch, uint64 hostTsSec, uint64 blockTs)',
  'event PqSealed(bytes32 indexed nodeId, uint64 fromEpoch, uint64 toEpoch, bytes32 sigHash)',
  'event NodeReset(bytes32 indexed nodeId, bytes32 newGenesisCommit)',
];
const E = (e) => ({ merkleRoot: e.merkleRoot, count: Number(e.count), chainHash: e.chainHash, hostTsSec: Number(e.hostTsSec), blockTs: Number(e.blockTs) });

export async function sha256Hex(bytes) {
  return V.bytesToHex(V.H(bytes));
}

/** step(id, status, detail) is called as each check completes so the UI can animate it. */
export async function verifyBundle(bundle, rpc, step) {
  const R = { checks: [], receipts: [], findings: [], silence: [], correlations: [], skews: [], pq: [], late: [], ok: true };
  const check = (id, title, ok, detail, warn = false) => {
    const c = { id, title, ok, warn, detail };
    R.checks.push(c);
    if (!ok && !warn) R.ok = false;
    step?.(c);
    return ok;
  };
  if (bundle.format !== 'indelix-bundle-v1') throw new Error('not an Indelix bundle (format ≠ indelix-bundle-v1)');

  const provider = new JsonRpcProvider(rpc, undefined, { staticNetwork: true });
  const net = await provider.getNetwork();
  check('chain', 'Connected to the ledger', Number(net.chainId) === Number(bundle.chain.chainId), `chainId ${net.chainId} (bundle says ${bundle.chain.chainId}) via ${rpc}`);
  const code = await provider.getCode(bundle.chain.contract);
  check('contract', 'IndelixLedger contract present', code && code !== '0x', `${bundle.chain.contract} · ${(code.length - 2) / 2} bytes of code`);
  const c = new Contract(bundle.chain.contract, ABI, provider);
  const blockTs = {};
  const tsOf = async (n) => { if (!(n in blockTs)) blockTs[n] = (await provider.getBlock(n)).timestamp; return blockTs[n]; };

  const nid = V.nodeIdBytes32(bundle.node.id);
  check('nodeid', 'Node identity', nid === bundle.node.nodeIdBytes32, `${bundle.node.id} → keccak256 = ${nid.slice(0, 18)}…`);
  const node = await c.getNode(nid);
  check('node', 'Node registered on-chain', node.exists, `signer ${node.signer}; genesis commitment ${node.genesisCommit.slice(0, 18)}…; last epoch ${node.lastEpoch}`);
  const resets = await c.queryFilter(c.filters.NodeReset(nid), bundle.chain.deployBlock || 0);
  check('genesis', 'Genesis commitment matches', node.genesisCommit === bundle.node.genesisCommit || resets.length > 0,
    node.genesisCommit === bundle.node.genesisCommit ? 'K₀ escrowed to the auditor; the chain holds only its commitment' : `${resets.length} public key-era reset(s) since the bundle`, node.genesisCommit !== bundle.node.genesisCommit);

  // ── epochs & chain hashes ──
  const { fromEpoch: from, toEpoch: to } = bundle.range;
  const onchain = {};
  for (let lo = from; lo <= to; lo += 300) {
    const hi = Math.min(to, lo + 299);
    const arr = await c.getEpochRange(nid, lo, hi);
    arr.forEach((e, i) => { onchain[lo + i] = E(e); });
  }
  let prev = from > 1 ? (await c.getEpoch(nid, from - 1)).chainHash : ZeroHash;
  let mism = 0, recompute = 0, gaps = 0;
  const byEpoch = Object.fromEntries(bundle.epochs.map((e) => [e.epoch, e]));
  for (let e = from; e <= to; e++) {
    const oc = onchain[e];
    if (!oc || oc.blockTs === 0) { gaps++; continue; }
    const b = byEpoch[e];
    if (b && (b.root !== oc.merkleRoot || b.count !== oc.count || b.chainHash !== oc.chainHash)) mism++;
    if (V.chainHash(prev, nid, e, oc.merkleRoot, oc.count) !== oc.chainHash) recompute++;
    prev = oc.chainHash;
    if (oc.blockTs - oc.hostTsSec > 5) R.late.push({ epoch: e, delay: oc.blockTs - oc.hostTsSec });
  }
  const n = to - from + 1;
  check('epochs', `All ${n.toLocaleString()} epochs anchored, no gaps`, gaps === 0, `${n - gaps} of ${n} epochs found on-chain`);
  check('bundle-epochs', 'Bundle epochs equal on-chain epochs', mism === 0, mism ? `${mism} epoch(s) in the bundle disagree with the ledger` : 'every root, count and chain hash matches');
  check('chainhash', 'Chain-hash sequence recomputed independently', recompute === 0, `keccak256(prev, nodeId, epoch, root, count) for ${n.toLocaleString()} epochs — ${recompute} mismatch(es)`);
  if (R.late.length) check('late', `${R.late.length} epoch(s) anchored late`, true, 'LATE — needs auditor check (VALID-LATE is verified with escrowed keys in auditor mode)', true);

  // ── disclosed lines (findings originals) ──
  const rootCache = {};
  const rootFor = async (nodeIdHex, epoch) => {
    if (nodeIdHex === nid && onchain[epoch]) return onchain[epoch].merkleRoot;
    const k = `${nodeIdHex}:${epoch}`;
    if (!rootCache[k]) rootCache[k] = (await c.getEpoch(nodeIdHex, epoch)).merkleRoot;
    return rootCache[k];
  };
  let dOk = 0;
  for (const d of bundle.disclosed) {
    const leaf = V.recordLeaf(d.record);
    const good = V.hx(leaf) === d.record.leaf && V.verifyInclusion(leaf, d.leafIndex, d.treeSize, d.proof, await rootFor(nid, d.epoch));
    d._ok = good;
    if (good) dOk++;
  }
  check('disclosed', 'Disclosed original lines proven in anchored roots', dOk === bundle.disclosed.length,
    `${dOk}/${bundle.disclosed.length} Merkle inclusion proofs verified (RFC 9162)`);

  // ── receipts ──
  let rOk = 0, rEv = 0;
  const evCache = {};
  for (const r of bundle.receipts) {
    const leaf = V.recordLeaf(r.record);
    const root = await rootFor(r.nodeIdBytes32, r.epoch);
    const incl = V.hx(leaf) === r.record.leaf && V.verifyInclusion(leaf, r.leafIndex, r.treeSize, r.proof, root);
    const key = `${r.nodeIdBytes32}:${r.epoch}`;
    if (!evCache[key]) evCache[key] = await c.queryFilter(c.filters.TamperReceipt(r.nodeIdBytes32, r.epoch), bundle.chain.deployBlock || 0);
    const ev = evCache[key].find((x) => x.args.receiptLeaf === r.record.leaf);
    if (incl) rOk++;
    if (ev) rEv++;
    R.receipts.push({ ...r, inclusion: incl, event: ev ? { tx: ev.transactionHash, block: ev.blockNumber, ts: await tsOf(ev.blockNumber), kind: V.KIND_NAMES[Number(ev.args.kind)] } : null });
  }
  check('receipts', 'Tamper receipts proven and emitted on-chain', rOk === bundle.receipts.length && rEv === bundle.receipts.length,
    `${rOk}/${bundle.receipts.length} inclusion proofs · ${rEv}/${bundle.receipts.length} TamperReceipt events found`);

  // ── post-quantum seals ──
  const pqEvents = await c.queryFilter(c.filters.PqSealed(nid), bundle.chain.deployBlock || 0);
  let pqOk = 0;
  for (const s of bundle.pqSeals) {
    const sig = V.b64(s.sig), pk = V.b64(s.pqPubKey);
    const chTo = onchain[s.to]?.chainHash || (await c.getEpoch(nid, s.to)).chainHash;
    const sigOk = V.verifyPq(pk, bundle.node.id, s.from, s.to, chTo, sig);
    const ev = pqEvents.find((x) => Number(x.args.fromEpoch) === s.from && Number(x.args.toEpoch) === s.to);
    const evOk = ev && ev.args.sigHash === V.hx(V.H(sig));
    if (sigOk && evOk) pqOk++;
    R.pq.push({ from: s.from, to: s.to, sigOk, evOk, current: V.hx(V.H(pk)) === node.pqPubKeyHash });
  }
  check('pq', 'ML-DSA-44 post-quantum epoch seals', pqOk === bundle.pqSeals.length,
    `${pqOk}/${bundle.pqSeals.length} signatures verified (FIPS 204) and matched to PqSealed events`, bundle.pqSeals.length === 0);

  // ── silence, correlation, clock ──
  const sb = await c.queryFilter(c.filters.SilenceBreach(nid), bundle.chain.deployBlock || 0);
  const se = await c.queryFilter(c.filters.SilenceEnded(nid), bundle.chain.deployBlock || 0);
  R.silence = sb.map((x) => ({ lastSeen: Number(x.args.lastSeen), detectedAt: Number(x.args.detectedAt), reporter: x.args.reporter, tx: x.transactionHash }));
  R.silenceEnded = se.map((x) => ({ from: Number(x.args.silentSince), to: Number(x.args.resumedAt) }));
  check('silence', 'Blind periods recorded on-chain', true, `${sb.length} SilenceBreach · ${se.length} SilenceEnded (permissionless dead-man's switch)`, sb.length > 0);
  const ca = await c.queryFilter(c.filters.CorrelationAlert(nid), bundle.chain.deployBlock || 0);
  R.correlations = [];
  for (const x of ca) R.correlations.push({ kind: x.args.kind, epoch: Number(x.args.epoch), evidence: x.args.evidenceHash, tx: x.transactionHash, ts: await tsOf(x.blockNumber) });
  check('witness', 'Two-witness corroboration', true, `${ca.length} correlation alert(s) (GHOST_SESSION = host omitted what the gateway saw)`, ca.length > 0);
  const sk = await c.queryFilter(c.filters.ClockSkew(nid), bundle.chain.deployBlock || 0);
  R.skews = sk.map((x) => ({ epoch: Number(x.args.epoch), host: Number(x.args.hostTsSec), block: Number(x.args.blockTs) }));
  check('clock', 'Host clock vs consensus time', true, `${sk.length} ClockSkew event(s)`, sk.length > 0);
  R.findings = bundle.findings;
  // CERT-In: time first noticed = earliest ON-CHAIN evidence (consensus time, not the host clock)
  const firsts = [...R.receipts.filter((r) => r.event && r.kind !== 'MAINTENANCE').map((r) => r.event.ts), ...R.silence.map((s) => s.detectedAt),
    ...R.correlations.map((x) => x.ts)];
  R.firstNoticed = firsts.length ? Math.min(...firsts) : null;
  return R;
}
