"""indelix_core.verify — the single verification module (README §10.8)."""
from indelix_core import crypto as C
from indelix_core import merkle
from indelix_core import verify as V

K0 = bytes(range(32))


def sealed_epoch(e=7, lines=("a", "b", "c")):
    s = C.KeySchedule(K0).seal_key(e)
    recs = [C.seal_record(s, {"node": "victim-01", "seq": i, "src": "app", "ts": i, "ntp_off": 0, "line": l, "rk": None})
            for i, l in enumerate(lines)]
    root = merkle.mth([C.unhx(r["leaf"]) for r in recs])
    tag = C.hx(C.epoch_tag(s, root, len(recs), e))
    return s, recs, root, tag


def onchain(e, root, count, host_ts=1000, block_ts=1000):
    return {"epoch": e, "merkleRoot": root, "count": count, "hostTsSec": host_ts, "blockTs": block_ts}


def test_valid_restored_tampered_deleted():
    s, recs, root, _ = sealed_epoch()
    oc = onchain(7, root, 3)
    assert V.verify_epoch(oc, recs, recs).status == V.VALID
    assert V.verify_epoch(oc, None, recs).status == V.RESTORED
    bad = [dict(r) for r in recs]
    bad[1]["line"] = "b (edited)"
    r = V.verify_epoch(oc, bad, recs, seal_key=s)
    assert r.status == V.TAMPERED and any(f.type == "MODIFIED" and f.seq == 1 for f in r.findings)
    assert V.verify_epoch(oc, None, None).status == V.DELETED_UNRECOVERABLE


def test_forward_integrity_violation():
    s, recs, root, _ = sealed_epoch()
    later = C.KeySchedule(K0).seal_key(20)  # attacker re-seals with a LATER key
    forged = [C.seal_record(later, {**r, "line": r["line"] + "!"}) for r in recs]
    r = V.verify_epoch(onchain(7, root, 3), forged, recs, seal_key=s)
    assert any(f.type == "FORWARD_INTEGRITY_VIOLATION" for f in r.findings)


def test_late_rules_section_10_8_step_3():
    s, recs, root, tag = sealed_epoch()
    late = onchain(7, root, 3, host_ts=1000, block_ts=1030)
    assert V.verify_epoch(late, recs, recs).late_status == "NEEDS_AUDITOR"          # browser / no keys
    assert V.verify_epoch(late, recs, recs, seal_key=s, epoch_tag_hex=tag).late_status == "VALID_LATE"  # pre-compromise
    r = V.verify_epoch(late, recs, recs, seal_key=s, epoch_tag_hex=tag, post_silence=True)
    assert r.late_status == "LATE_POST_SILENCE_UNVERIFIABLE"                           # key may be stolen
    r = V.verify_epoch(late, recs, recs, seal_key=s, epoch_tag_hex=tag, post_silence=True, corroborated=True)
    assert r.late_status == "VALID_LATE"                                               # gateway witness covered it
    bogus = C.hx(b"\x00" * 32)
    assert V.verify_epoch(late, recs, recs, seal_key=s, epoch_tag_hex=bogus).late_status == "FORGED_LATE"


def test_chain_sequence_and_disclosure():
    _, recs, root, _ = sealed_epoch()
    nid = C.node_id_bytes32("victim-01")
    ch1 = C.chain_hash(b"\x00" * 32, nid, 1, root, 3)
    eps = [{"epoch": 1, "merkleRoot": root, "count": 3, "chainHash": ch1}]
    assert V.verify_chain_sequence(nid, eps) == []
    eps[0]["chainHash"] = b"\x01" * 32
    assert V.verify_chain_sequence(nid, eps) == [1]
    idx, proof = V.proof_for(recs, 2)
    assert V.verify_disclosed(recs[2], idx, 3, proof, root)
    assert not V.verify_disclosed({**recs[2], "line": "x"}, idx, 3, proof, root)
