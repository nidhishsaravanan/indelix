"""Post-quantum epoch seals — ML-DSA-44 (NIST FIPS 204), README §10.7.

dilithium-py is a pure-Python reference implementation: correct and interoperable with
@noble/post-quantum (verified in Phase 0), but NOT constant-time and not for production.
Production: liboqs or an HSM.
"""
from __future__ import annotations

import base64

from dilithium_py.ml_dsa import ML_DSA_44

from .crypto import H, pq_statement

PQ_INTERVAL = 10  # epochs per PQ seal


def keygen() -> tuple[bytes, bytes]:
    return ML_DSA_44.keygen()


def sign_range(sk: bytes, node: str, frm: int, to: int, chain_hash_to: bytes) -> bytes:
    return ML_DSA_44.sign(sk, pq_statement(node, frm, to, chain_hash_to))


def verify_range(pk: bytes, node: str, frm: int, to: int, chain_hash_to: bytes, sig: bytes) -> bool:
    try:
        return ML_DSA_44.verify(pk, pq_statement(node, frm, to, chain_hash_to), sig)
    except Exception:
        return False


def pk_hash(pk: bytes) -> bytes:
    return H(pk)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)
