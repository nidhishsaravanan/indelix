"""Indelix cryptographic primitives — README §10 (implemented exactly).

H = SHA-256, HMAC = HMAC-SHA-256, u64(x) = 8-byte big-endian, ‖ = concat.

Key schedule (forward-secure ratchet with key separation, §10.2):
    K_1     = HMAC(K_0, b"ratchet" ‖ u64(0))
    S_t     = HMAC(K_t, b"seal"    ‖ u64(t))      per-epoch SEALING key
    K_{t+1} = HMAC(K_t, b"ratchet" ‖ u64(t))      CHAIN key, used only to derive the next keys

A key era that starts at epoch E (after a NodeReset) treats its K_0 as K_{E-1}.
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import os
from typing import Any, Iterable

from eth_abi import encode as abi_encode
from eth_utils import keccak

GENESIS_DOMAIN = b"INDELIX-GENESIS-v1"
PQSEAL_DOMAIN = b"INDELIX-PQSEAL-v1"
EMPTY_ROOT = hashlib.sha256(b"").digest()


# ───────────────────────────── basics ─────────────────────────────
def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac(key: bytes | bytearray, data: bytes) -> bytes:
    return _hmac.new(bytes(key), data, hashlib.sha256).digest()


def u64(x: int) -> bytes:
    return int(x).to_bytes(8, "big")


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def unhx(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def node_id_bytes32(node: str) -> bytes:
    """On-chain node identifier: keccak256(utf8(nodeName))."""
    return keccak(text=node)


def wipe(buf: bytearray) -> None:
    """Best-effort erasure of key material (Python cannot guarantee no stray copies — §10.2)."""
    for i in range(len(buf)):
        buf[i] = 0


# ───────────────────────────── genesis & ratchet ─────────────────────────────
def new_genesis_key() -> bytearray:
    return bytearray(os.urandom(32))


def genesis_commit(k0: bytes | bytearray) -> bytes:
    return H(GENESIS_DOMAIN + bytes(k0))


def ratchet(k_t: bytes | bytearray, t: int) -> bytearray:
    """K_{t+1} = HMAC(K_t, "ratchet" ‖ u64(t))."""
    return bytearray(hmac(k_t, b"ratchet" + u64(t)))


def seal_key(k_t: bytes | bytearray, t: int) -> bytes:
    """S_t = HMAC(K_t, "seal" ‖ u64(t))."""
    return hmac(k_t, b"seal" + u64(t))


def derive_chain_key(k0: bytes, t: int, era_start: int = 1) -> bytearray:
    """Auditor mode: derive K_t from an escrowed K_0 whose era starts at `era_start`."""
    if t < era_start:
        raise ValueError(f"epoch {t} precedes era start {era_start}")
    k = bytearray(k0)
    for i in range(era_start - 1, t):
        k = ratchet(k, i)
    return k


class KeySchedule:
    """Fast sequential auditor-side key derivation (caches the last derived chain key)."""

    def __init__(self, k0: bytes, era_start: int = 1):
        self.k0 = bytes(k0)
        self.era_start = era_start
        self._t = era_start - 1
        self._k = bytearray(k0)

    def chain_key(self, t: int) -> bytes:
        if t < self.era_start:
            raise ValueError("epoch precedes era")
        if t < self._t + 1 and t != self._t:
            self._t, self._k = self.era_start - 1, bytearray(self.k0)
        while self._t < t:
            self._k = ratchet(self._k, self._t)
            self._t += 1
        return bytes(self._k)

    def seal_key(self, t: int) -> bytes:
        return seal_key(self.chain_key(t), t)


# ───────────────────────────── record sealing (§10.3) ─────────────────────────────
CANONICAL_KEYS = ("node", "seq", "src", "ts", "ntp_off", "line", "rk")


def canonical(record: dict[str, Any]) -> bytes:
    """Compact JSON with sorted keys over exactly the canonical fields.

    `ensure_ascii=False` matches JavaScript's JSON.stringify, so the browser verifier
    reproduces byte-identical canonical forms.
    """
    obj = {k: record.get(k) for k in CANONICAL_KEYS}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def salt_for(s_t: bytes, seq: int) -> bytes:
    return hmac(s_t, b"salt" + u64(seq))[:16]


def leaf_hash(salt: bytes, canon: bytes) -> bytes:
    """RFC 9162 leaf: H(0x00 ‖ salt ‖ canonical)."""
    return H(b"\x00" + salt + canon)


def record_tag(s_t: bytes, leaf: bytes) -> bytes:
    return hmac(s_t, b"tag" + leaf)


def seal_record(s_t: bytes, record: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of `record` with salt, leaf and tag filled in."""
    canon = canonical(record)
    salt = salt_for(s_t, record["seq"])
    leaf = leaf_hash(salt, canon)
    tag = record_tag(s_t, leaf)
    out = dict(record)
    out.update(salt=hx(salt), leaf=hx(leaf), tag=hx(tag))
    return out


def recompute_leaf(record: dict[str, Any]) -> bytes:
    """Third-party check: recompute a disclosed record's leaf from its stored salt (no keys needed)."""
    return leaf_hash(unhx(record["salt"]), canonical(record))


def check_record_tag(s_t: bytes, record: dict[str, Any]) -> bool:
    """Auditor check: salt and tag must both derive from the epoch's sealing key."""
    leaf = recompute_leaf(record)
    return (
        _hmac.compare_digest(salt_for(s_t, record["seq"]), unhx(record["salt"]))
        and _hmac.compare_digest(record_tag(s_t, leaf), unhx(record["tag"]))
    )


# ───────────────────────────── epoch seal (§10.5) ─────────────────────────────
def epoch_tag(s_t: bytes, root: bytes, count: int, t: int) -> bytes:
    return hmac(s_t, b"epoch" + root + u64(count) + u64(t))


def chain_hash(prev: bytes, node_id: bytes, t: int, root: bytes, count: int) -> bytes:
    """keccak256(abi.encode(prevChainHash, nodeId, uint64 epoch, root, uint32 count)) — mirrors the contract."""
    return keccak(abi_encode(["bytes32", "bytes32", "uint64", "bytes32", "uint32"], [prev, node_id, t, root, count]))


def chain_hash_sequence(node_id: bytes, epochs: Iterable[tuple[int, bytes, int]], prev: bytes = b"\x00" * 32) -> list[bytes]:
    out = []
    for t, root, count in epochs:
        prev = chain_hash(prev, node_id, t, root, count)
        out.append(prev)
    return out


def pq_statement(node: str, frm: int, to: int, chain_hash_to: bytes) -> bytes:
    return H(PQSEAL_DOMAIN + node.encode() + u64(frm) + u64(to) + chain_hash_to)


def agent_hash(paths: Iterable[str]) -> bytes:
    """H(agent source files, sorted by path)."""
    h = hashlib.sha256()
    for p in sorted(paths):
        with open(p, "rb") as f:
            h.update(f.read())
    return h.digest()
