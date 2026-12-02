"""Phase 0 smoke test 1: sign with dilithium-py (ML-DSA-44), emit JSON for the Node verifier."""
import hashlib, json, sys
from dilithium_py.ml_dsa import ML_DSA_44

pk, sk = ML_DSA_44.keygen()
stmt = hashlib.sha256(b"INDELIX-PQSEAL-v1" + b"victim-01" + (1).to_bytes(8, "big") + (10).to_bytes(8, "big") + b"\x11" * 32).digest()
sig = ML_DSA_44.sign(sk, stmt)
assert ML_DSA_44.verify(pk, stmt, sig)
json.dump({"pk": pk.hex(), "msg": stmt.hex(), "sig": sig.hex()}, sys.stdout)
