"""Phase 1 acceptance — indelix_core crypto, Merkle, receipts (README §10, §7.3, §14 Phase 1)."""
import hashlib
import hmac as std_hmac

import pytest
from eth_abi import encode
from eth_utils import keccak

from indelix_core import crypto as C
from indelix_core import merkle as M
from indelix_core import receipts as R
from indelix_core import pq


# ───────────────────────────── ratchet & keys ─────────────────────────────
def test_ratchet_determinism_k0_to_k100():
    k0 = bytes(range(32))
    k = bytearray(k0)
    manual = []
    for t in range(100):
        k = C.ratchet(k, t)
        manual.append(bytes(k))
    # K_1 = HMAC(K0, "ratchet" ‖ u64(0)) by definition
    assert manual[0] == std_hmac.new(k0, b"ratchet" + (0).to_bytes(8, "big"), hashlib.sha256).digest()
    assert bytes(C.derive_chain_key(k0, 100)) == manual[99]
    ks = C.KeySchedule(k0)
    assert ks.chain_key(100) == manual[99]
    assert ks.chain_key(7) == manual[6]  # going backwards resets from K0 correctly
    assert ks.seal_key(42) == C.seal_key(manual[41], 42)


def test_seal_key_is_separated_from_chain_key():
    k0 = bytes(32)
    k5 = C.derive_chain_key(k0, 5)
    s5 = C.seal_key(k5, 5)
    assert s5 != bytes(k5)
    assert s5 != bytes(C.derive_chain_key(k0, 6))
    assert C.seal_key(k5, 5) != C.seal_key(k5, 6)


def test_era_start_after_reset():
    k0 = bytes([7]) * 32
    # an era starting at epoch 11 treats K0 as K_10
    assert bytes(C.derive_chain_key(k0, 11, era_start=11)) == bytes(C.ratchet(k0, 10))
    with pytest.raises(ValueError):
        C.derive_chain_key(k0, 3, era_start=11)


def test_genesis_commit():
    k0 = bytes(32)
    assert C.genesis_commit(k0) == hashlib.sha256(b"INDELIX-GENESIS-v1" + k0).digest()


# ───────────────────────────── record sealing ─────────────────────────────
REC = {"node": "victim-01", "seq": 10423, "src": "app", "ts": 1763628000123, "ntp_off": -4, "rk": None,
       "line": "2026-11-21T10:00:00Z event=ADMIN_LOGIN_SUCCESS user=admin ip=203.0.113.9 request_id=ab12"}


def test_canonical_is_sorted_compact_and_ignores_extra_fields():
    c = C.canonical({**REC, "epoch": 5, "mitre": "x"})
    assert c.startswith(b'{"line":')
    assert b" " not in c.split(b'"line":')[0]
    assert b"epoch" not in c and b"mitre" not in c
    assert c == C.canonical(REC)


def test_canonical_non_ascii_matches_js():
    c = C.canonical({**REC, "line": "उपयोगकर्ता login ✓"})
    assert "उपयोगकर्ता".encode() in c


def test_one_byte_change_breaks_tag_and_leaf():
    s = C.seal_key(C.derive_chain_key(bytes(32), 3), 3)
    sealed = C.seal_record(s, REC)
    assert C.check_record_tag(s, sealed)
    tampered = dict(sealed, line=sealed["line"].replace("203.0.113.9", "203.0.113.8"))
    assert C.recompute_leaf(tampered) != C.unhx(sealed["leaf"])
    assert not C.check_record_tag(s, tampered)
    # a key from a different epoch cannot produce valid tags (forward integrity)
    s_other = C.seal_key(C.derive_chain_key(bytes(32), 4), 4)
    forged = C.seal_record(s_other, tampered)
    assert not C.check_record_tag(s, forged)


def test_salts_differ_per_seq_and_hide_short_lines():
    s = C.seal_key(bytes(32), 1)
    a = C.seal_record(s, {**REC, "seq": 1, "line": "ok"})
    b = C.seal_record(s, {**REC, "seq": 2, "line": "ok"})
    assert a["salt"] != b["salt"] and a["leaf"] != b["leaf"]
    assert len(C.unhx(a["salt"])) == 16


def test_chain_hash_matches_solidity_abi_encode():
    prev, nid, root = b"\x11" * 32, C.node_id_bytes32("victim-01"), b"\x22" * 32
    expected = keccak(encode(["bytes32", "bytes32", "uint64", "bytes32", "uint32"], [prev, nid, 9, root, 14]))
    assert C.chain_hash(prev, nid, 9, root, 14) == expected
    seq = C.chain_hash_sequence(nid, [(1, root, 1), (2, root, 2)])
    assert seq[1] == C.chain_hash(seq[0], nid, 2, root, 2)


def test_epoch_tag():
    s = bytes(32)
    t1 = C.epoch_tag(s, b"\x01" * 32, 5, 9)
    assert t1 != C.epoch_tag(s, b"\x01" * 32, 6, 9)


# ───────────────────────────── Merkle (RFC 9162) ─────────────────────────────
def _h(b):
    return hashlib.sha256(b).digest()


def test_rfc9162_empty_single_and_structure():
    assert M.mth([]) == _h(b"")
    leaves = [_h(b"\x00" + bytes([i])) for i in range(7)]
    assert M.mth(leaves[:1]) == leaves[0]
    # n=3 → k=2: H(1 ‖ H(1‖l0‖l1) ‖ l2)
    n01 = _h(b"\x01" + leaves[0] + leaves[1])
    assert M.mth(leaves[:3]) == _h(b"\x01" + n01 + leaves[2])
    # n=7 → k=4
    n23 = _h(b"\x01" + leaves[2] + leaves[3])
    n0123 = _h(b"\x01" + n01 + n23)
    n45 = _h(b"\x01" + leaves[4] + leaves[5])
    right = _h(b"\x01" + n45 + leaves[6])
    assert M.mth(leaves) == _h(b"\x01" + n0123 + right)


def test_rfc6962_reference_root():
    """Certificate Transparency reference vector (RFC 6962 test data, same MTH as RFC 9162)."""
    data = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
    leaves = [_h(b"\x00" + bytes.fromhex(d)) for d in data]
    assert M.mth(leaves).hex() == "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33, 100])
def test_inclusion_proofs_roundtrip(n):
    leaves = [_h(b"\x00" + i.to_bytes(4, "big")) for i in range(n)]
    root = M.mth(leaves)
    for i in range(n):
        proof = M.inclusion_proof(i, leaves)
        assert M.verify_inclusion(leaves[i], i, n, proof, root)
        assert len(proof) <= max(1, (n - 1).bit_length())
        if n > 1:
            assert not M.verify_inclusion(leaves[(i + 1) % n], i, n, proof, root)
            assert not M.verify_inclusion(leaves[i], i, n, proof, b"\x00" * 32)


# ───────────────────────────── receipts (§7.3 table) ─────────────────────────────
@pytest.mark.parametrize("cmd,kind", [
    ("rm -rf /var/log/app/app.log", "LOG_DELETE"),
    ("rm -rf /var/log/* /var/lib/indelix/*", "LOG_DELETE"),
    ("shred -u /var/log/auth.log", "LOG_DELETE"),
    ("truncate -s 0 /var/log/auth.log", "LOG_TRUNCATE"),
    ("sh -c : > /var/log/app/app.log", "LOG_TRUNCATE"),
    ("sed -i /203.0.113.9/d /var/log/app/app.log", "LOG_EDIT"),
    ("perl -i -pe s/x/y/ /var/log/auth.log", "LOG_EDIT"),
    ("journalctl --vacuum-time=1s", "JOURNAL_PURGE"),
    ("bash -c history -c; unset HISTFILE", "HISTORY_CLEAR"),
    ("rm -f /root/.bash_history", "HISTORY_CLEAR"),
    ("pkill -9 -f indelix-agent", "LOGGER_KILL"),
    ("killall rsyslogd", "LOGGER_KILL"),
    ("systemctl stop auditd", "LOGGER_KILL"),
    ("iptables -A OUTPUT -p tcp --dport 8545 -j DROP", "TELEMETRY_BLOCK"),
    ("nft add rule inet filter output drop", "TELEMETRY_BLOCK"),
    ("date -s 2020-01-01", "CLOCK_CHANGE"),
    ("timedatectl set-time 2020-01-01", "CLOCK_CHANGE"),
    ("hwclock --set --date 2020-01-01", "CLOCK_CHANGE"),
    ("sed -i /snoopy/d /etc/ld.so.preload", "SENSOR_DISABLE"),
    ("auditctl -e 0", "SENSOR_DISABLE"),
    ("/usr/sbin/logrotate /etc/logrotate.conf", "MAINTENANCE"),
])
def test_receipt_classification(cmd, kind):
    c = R.classify_command(cmd)
    assert c is not None and c.kind == kind, (cmd, c)
    assert c.code == R.KINDS[kind]
    assert c.priority == (kind != "MAINTENANCE")


@pytest.mark.parametrize("cmd", ["ls -la /var/log", "cat /var/log/app/app.log", "tail -f /var/log/auth.log",
                                 "python -m app.server", "curl http://gateway/", "grep root /etc/passwd",
                                 "iptables -L OUTPUT -n", "date", "ps aux",
                                 "rm -f /tmp/indelix_sim_logger_hook /tmp/indelix_sim_clock_offset_sec", "iptables -F OUTPUT"])
def test_benign_commands_produce_no_receipt(cmd):
    assert R.classify_command(cmd) is None


def test_parse_snoopy_line():
    line = "victim-01 snoopy[4412]: [uid:0 sid:4380 ppid:4380 tty:/dev/pts/1 cwd:/root filename:/usr/bin/rm]: rm -rf /var/log/app/app.log"
    d = R.parse_snoopy(line)
    assert d["host"] == "victim-01" and d["pid"] == 4412 and d["uid"] == 0 and d["user"] == "root"
    assert d["tty"] == "/dev/pts/1" and d["ppid"] == 4380 and d["cmd"] == "rm -rf /var/log/app/app.log"


def test_receipt_kind_codes_match_contract_spec():
    assert [R.KINDS[k] for k in ["LOG_DELETE", "LOG_TRUNCATE", "LOG_EDIT", "JOURNAL_PURGE", "HISTORY_CLEAR",
                                  "LOGGER_KILL", "TELEMETRY_BLOCK", "CLOCK_CHANGE", "SENSOR_DISABLE",
                                  "MAINTENANCE"]] == list(range(1, 11))


# ───────────────────────────── PQ ─────────────────────────────
def test_pq_seal_roundtrip():
    pk, sk = pq.keygen()
    ch = b"\x33" * 32
    sig = pq.sign_range(sk, "victim-01", 1, 10, ch)
    assert pq.verify_range(pk, "victim-01", 1, 10, ch, sig)
    assert not pq.verify_range(pk, "victim-01", 1, 11, ch, sig)
