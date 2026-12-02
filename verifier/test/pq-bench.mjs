// E8 (browser/JS side): ML-DSA-44 keygen / sign / verify with @noble/post-quantum — median of 15 runs.
import { writeFileSync } from 'node:fs';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
const med = (f, n = 15) => { const xs = []; for (let i = 0; i < n; i++) { const t = performance.now(); f(); xs.push(performance.now() - t); } xs.sort((a, b) => a - b); return xs[Math.floor(n / 2)]; };
const seed = new Uint8Array(32).fill(7);
const { publicKey, secretKey } = ml_dsa44.keygen(seed);
const msg = new Uint8Array(32).fill(1);
const sig = ml_dsa44.sign(secretKey, msg);
const out = { keygen: med(() => ml_dsa44.keygen(seed)), sign: med(() => ml_dsa44.sign(secretKey, msg)), verify: med(() => ml_dsa44.verify(publicKey, msg, sig)) };
writeFileSync(new URL('../../docs/evidence/pq-js.json', import.meta.url), JSON.stringify(out, null, 1));
console.log('JS ML-DSA-44 (ms):', out);
