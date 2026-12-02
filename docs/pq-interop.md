# Post-quantum interop (Phase 0, task 1)

* Python signer: `dilithium-py==1.1.0`, `ML_DSA_44.sign(sk, msg)` — pure ML-DSA, empty context (FIPS 204).
* Browser/Node verifier: `@noble/post-quantum@0.4.1`, `ml_dsa44.verify(publicKey, msg, sig)` (argument order for 0.4.x).
* Statement signed: `stmt = H("INDELIX-PQSEAL-v1" ‖ nodeId ‖ u64(from) ‖ u64(to) ‖ chainHash_to)`.
* Sizes: pk 1312 B, sk 2560 B, signature 2420 B. Python timings on the dev laptop: keygen 6 ms, sign 50 ms, verify 6 ms.

Result: **interoperable**. The browser verifier checks ML-DSA seals itself, so no Python-only fallback is needed.

Caveat (README §17): dilithium-py is not constant-time and is not for production; use liboqs or an HSM there.
