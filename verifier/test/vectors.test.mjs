// The browser verifier's core must reproduce every value indelix_core (Python) produced.
import { readFileSync } from 'node:fs';
import * as V from '../src/core.js';

const T = JSON.parse(readFileSync(new URL('../../docs/test-vectors.json', import.meta.url), 'utf8'));
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log('FAIL', name); } };
const hex = V.bytesToHex;

ok('genesis commit', hex(V.genesisCommit(V.hexToBytes(T.genesisCommit.k0))) === T.genesisCommit.commit);
let k = V.hexToBytes(T.genesisCommit.k0);
const keys = {};
for (let t = 1; t <= 100; t++) { k = V.ratchet(k, t - 1); keys[t] = k; }
for (const r of T.ratchet) {
  ok(`K_${r.t}`, hex(keys[r.t]) === r.K_t);
  ok(`S_${r.t}`, hex(V.sealKey(keys[r.t], r.t)) === r.S_t);
}
ok('nodeIdBytes32', V.nodeIdBytes32('victim-01') === '0x' + T.nodeIdBytes32['victim-01']);
for (const [i, c] of T.records.entries()) {
  ok(`canonical #${i}`, V.canonical(c.record) === c.canonical);
  ok(`leaf #${i}`, '0x' + hex(V.leafHash(c.salt, V.canonical(c.record))) === c.leaf);
}
ok('empty root', hex(V.mth([])) === T.emptyRoot);
for (const m of T.merkle) {
  const leaves = m.leaves.map(V.hexToBytes);
  ok(`mth n=${leaves.length}`, hex(V.mth(leaves)) === m.root);
  m.proofs.forEach((p, i) => {
    ok(`proof n=${leaves.length} i=${i}`, V.verifyInclusion(leaves[i], i, leaves.length, p, m.root));
    if (leaves.length > 1) ok(`reject n=${leaves.length} i=${i}`, !V.verifyInclusion(leaves[(i + 1) % leaves.length], i, leaves.length, p, m.root));
  });
}
const rfcLeaves = T.rfc6962.data.map((d) => V.H(V.concat(new Uint8Array([0]), V.hexToBytes(d))));
ok('RFC 6962 reference root', hex(V.mth(rfcLeaves)) === T.rfc6962.root);
for (const c of T.chainHash) ok(`chainHash e${c.epoch}`, V.chainHash('0x' + c.prev, '0x' + c.nodeId, c.epoch, '0x' + c.root, c.count) === '0x' + c.chainHash);
const q = T.pq;
ok('pq statement', hex(V.pqStatement(q.node, q.from, q.to, q.chainHashTo)) === q.statement);
ok('pq verify (dilithium-py → noble)', V.verifyPq(V.hexToBytes(q.pk), q.node, q.from, q.to, q.chainHashTo, V.hexToBytes(q.sig)));
ok('pq reject wrong range', !V.verifyPq(V.hexToBytes(q.pk), q.node, q.from, q.to + 1, q.chainHashTo, V.hexToBytes(q.sig)));
ok('pq pk hash', hex(V.H(V.hexToBytes(q.pk))) === q.pkHash);
console.log(`test vectors: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
