"""indelix_core.verify — THE verification logic (README §10.8). Everything else calls this.

Per epoch, given what the ledger says and whatever evidence survives:
  1. chain-hash sequence recomputed from (epoch, root, count) must match the on-chain chain hashes
  2. records: host store → else vault. Recompute RFC 9162 root from the stored salts/leaves:
        host matches                         → VALID
        host missing,  vault matches         → RESTORED            (deleted from the host, recovered off-host)
        host differs,  vault matches         → TAMPERED            (+ exact diff: modified / deleted / injected)
        host differs,  no vault              → TAMPERED            (located via tags in auditor mode)
        nothing anywhere, count > 0          → DELETED_UNRECOVERABLE
  3. blockTs − hostTsSec > 5 s → LATE. Auditor mode (S_t derived from escrowed K0) checks epochTag:
        → VALID_LATE or FORGED_LATE. Without keys: "LATE — needs auditor check".
  4. auditor mode also checks every record tag under S_t: a record that verifies as a leaf but whose
     tag was made with any other key → FORWARD_INTEGRITY_VIOLATION (someone used a stolen later key).
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from nacl.public import PrivateKey, SealedBox

from . import crypto as C
from . import merkle

LATE_THRESHOLD_SEC = 5

VALID = "VALID"
RESTORED = "RESTORED"
TAMPERED = "TAMPERED"
DELETED_UNRECOVERABLE = "DELETED_UNRECOVERABLE"
CHAIN_BROKEN = "CHAIN_BROKEN"


@dataclass
class Finding:
    type: str  # MODIFIED | DELETED | INJECTED | FORWARD_INTEGRITY_VIOLATION | ROOT_MISMATCH | FORGED_LATE
    epoch: int
    seq: int | None = None
    detail: str = ""
    original: str | None = None
    found: str | None = None
    src: str | None = None


@dataclass
class EpochResult:
    epoch: int
    status: str
    count: int
    root: str
    host_ts: int
    block_ts: int
    late: bool = False
    late_status: str | None = None  # VALID_LATE | FORGED_LATE | LATE_POST_SILENCE_UNVERIFIABLE | NEEDS_AUDITOR
    late_note: str | None = None
    source: str | None = None  # host | vault | none
    restorable: bool = False
    findings: list[Finding] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        return d


def decrypt_batch(body: bytes, auditor_sk: bytes) -> tuple[dict, list[dict]]:
    """Vault batches are SealedBox(auditor_pub)-encrypted JSONL: header line + sealed records."""
    plain = SealedBox(PrivateKey(auditor_sk)).decrypt(body).decode()
    lines = [json.loads(l) for l in plain.splitlines() if l.strip()]
    return lines[0], lines[1:]


def records_root(records: list[dict]) -> bytes:
    leaves = [C.recompute_leaf(r) for r in sorted(records, key=lambda r: r["seq"])]
    return merkle.mth(leaves)


def _safe_root(records: list[dict] | None) -> bytes | None:
    if records is None:
        return None
    try:
        return records_root(records)
    except Exception:
        return b"corrupt"


def diff_records(epoch: int, host: list[dict], truth: list[dict]) -> list[Finding]:
    """Exact location of every change, by seq, against the authenticated (vault) copy."""
    out: list[Finding] = []
    hmap: dict[int, list[dict]] = {}
    for r in host:
        hmap.setdefault(r.get("seq"), []).append(r)
    tmap = {r["seq"]: r for r in truth}
    for seq, t in sorted(tmap.items()):
        hs = hmap.get(seq)
        if not hs:
            out.append(Finding("DELETED", epoch, seq, "line removed from host store", original=t["line"], src=t.get("src")))
            continue
        h = hs[0]
        if C.canonical(h) != C.canonical(t) or h.get("salt") != t.get("salt"):
            out.append(Finding("MODIFIED", epoch, seq, "line modified on host", original=t["line"], found=h.get("line"), src=t.get("src")))
        for extra in hs[1:]:
            out.append(Finding("INJECTED", epoch, seq, "duplicate seq injected", found=extra.get("line"), src=extra.get("src")))
    for seq, hs in sorted(hmap.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
        if seq not in tmap:
            for h in hs:
                out.append(Finding("INJECTED", epoch, seq, "record not in the anchored epoch", found=h.get("line"), src=h.get("src")))
    return out


def verify_epoch(onchain: dict, host_records: list[dict] | None, vault_records: list[dict] | None,
                 seal_key: bytes | None = None, epoch_tag_hex: str | None = None,
                 post_silence: bool = False, corroborated: bool = False) -> EpochResult:
    """Verify one epoch. `onchain` = {epoch, merkleRoot(bytes), count, hostTsSec, blockTs}.

    `post_silence`: the epoch was sealed inside a recorded silence window — i.e. after the attacker could have
    stolen K_{T_c}. Its epochTag then proves only that SOME holder of the key sealed it, so per §10.8 step 3 it is
    "LATE — post-silence, unverifiable" unless `corroborated` (by receipts or the gateway witness).
    """
    e = onchain["epoch"]
    root = onchain["merkleRoot"]
    count = onchain["count"]
    res = EpochResult(epoch=e, status=VALID, count=count, root=C.hx(root), host_ts=onchain["hostTsSec"], block_ts=onchain["blockTs"])
    res.late = onchain["blockTs"] - onchain["hostTsSec"] > LATE_THRESHOLD_SEC

    if count == 0 and root == C.EMPTY_ROOT and not host_records:
        res.source = "heartbeat"
    else:
        h_root = _safe_root(host_records) if host_records else None
        v_root = _safe_root(vault_records) if vault_records else None
        if h_root == root:
            res.status, res.source = VALID, "host"
            res.restorable = v_root == root
        elif v_root == root:
            res.source, res.restorable = "vault", True
            if not host_records:
                res.status = RESTORED
                res.findings = [Finding("DELETED", e, r["seq"], "host copy deleted — restored from vault", original=r["line"], src=r.get("src"))
                                for r in sorted(vault_records, key=lambda r: r["seq"])]
            else:
                res.status = TAMPERED
                res.findings = diff_records(e, host_records, vault_records)
        elif host_records:
            res.status, res.source = TAMPERED, "host"
            res.findings = [Finding("ROOT_MISMATCH", e, None, "host records do not match the anchored Merkle root; no off-host copy")]
        else:
            res.status, res.source = DELETED_UNRECOVERABLE, "none"

        # Auditor mode: tags must verify under THIS epoch's sealing key.
        if seal_key is not None and host_records and res.status == TAMPERED:
            for r in host_records:
                try:
                    ok = C.check_record_tag(seal_key, r)
                except Exception:
                    ok = False
                if not ok:
                    res.findings.append(Finding("FORWARD_INTEGRITY_VIOLATION", e, r.get("seq"),
                                                "record tag not produced by this epoch's key (forged with a different key)",
                                                found=r.get("line"), src=r.get("src")))

    if res.late:
        if seal_key is not None and epoch_tag_hex:
            ok = C.unhx(epoch_tag_hex) == C.epoch_tag(seal_key, root, count, e)
            if not ok:
                res.late_status = "FORGED_LATE"
                res.findings.append(Finding("FORGED_LATE", e, None, "late epoch's epochTag does not verify under S_t"))
            elif post_silence and not corroborated:
                res.late_status = "LATE_POST_SILENCE_UNVERIFIABLE"
                res.late_note = "sealed during a recorded silence (key may be compromised); no independent witness corroborates it"
            else:
                res.late_status = "VALID_LATE"
                res.late_note = ("sealed during a silence, corroborated by an independent witness" if post_silence
                                 else "sealed before compromise; epochTag verifies under the escrowed key")
        else:
            res.late_status = "NEEDS_AUDITOR"
    return res


def verify_chain_sequence(node_id: bytes, epochs: list[dict], start_prev: bytes = b"\x00" * 32) -> list[int]:
    """Recompute chainHash_t from (epoch, root, count); return epochs where it does not match the ledger."""
    bad, prev = [], start_prev
    for ep in sorted(epochs, key=lambda x: x["epoch"]):
        ch = C.chain_hash(prev, node_id, ep["epoch"], ep["merkleRoot"], ep["count"])
        if ch != ep["chainHash"]:
            bad.append(ep["epoch"])
        prev = ep["chainHash"]
    return bad


def proof_for(records: list[dict], seq: int) -> tuple[int, list[str]]:
    recs = sorted(records, key=lambda r: r["seq"])
    leaves = [C.recompute_leaf(r) for r in recs]
    idx = next(i for i, r in enumerate(recs) if r["seq"] == seq)
    return idx, [C.hx(p) for p in merkle.inclusion_proof(idx, leaves)]


def verify_disclosed(record: dict, leaf_index: int, tree_size: int, proof_hex: Iterable[str], root: bytes) -> bool:
    """Third-party check of ONE disclosed line (selective disclosure): no keys, no other lines."""
    return merkle.verify_inclusion(C.recompute_leaf(record), leaf_index, tree_size, [C.unhx(p) for p in proof_hex], root)


def summarize(results: list[EpochResult]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in results:
        out[r.status] = out.get(r.status, 0) + 1
        if r.late_status:
            out[r.late_status] = out.get(r.late_status, 0) + 1
    return out
