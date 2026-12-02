// Phase 0 smoke test 1: verify a dilithium-py ML-DSA-44 signature with @noble/post-quantum.
import { readFileSync } from 'node:fs';
import { ml_dsa44 } from '../../verifier/node_modules/@noble/post-quantum/esm/ml-dsa.js';
const v = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const hex = (h) => Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));
const ok = ml_dsa44.verify(hex(v.pk), hex(v.msg), hex(v.sig));
const msg2 = hex(v.msg); msg2[0] ^= 1;
const bad = ml_dsa44.verify(hex(v.pk), msg2, hex(v.sig));
console.log(JSON.stringify({ valid_signature_verifies: ok, tampered_message_rejected: !bad }));
process.exit(ok && !bad ? 0 : 1);
