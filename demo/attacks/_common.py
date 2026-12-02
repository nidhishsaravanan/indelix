"""Shared helpers for the attacker scripts (run as root on the victim)."""
import glob
import hashlib
import json
import os
import sys

sys.path.insert(0, "/opt/indelix")
from nacl.secret import SecretBox  # noqa: E402

STORE = "/var/lib/indelix"


def steal_state():
    """Root can read the agent's state file and its environment — so assume the CURRENT key leaks."""
    key = hashlib.sha256((os.environ.get("STATE_KEY", "indelix-demo-state-key") + "victim-01").encode()).digest()
    with open(f"{STORE}/state.enc", "rb") as f:
        return json.loads(SecretBox(key).decrypt(f.read()))


def epoch_files():
    files = glob.glob(f"{STORE}/epoch-*.jsonl")
    return sorted(files, key=lambda p: int(p.rsplit("-", 1)[1].split(".")[0]))


def read(p):
    with open(p) as f:
        return [json.loads(l) for l in f if l.strip()]


def write(p, recs):
    with open(p, "w") as f:
        f.writelines(json.dumps(r, separators=(",", ":")) + "\n" for r in recs)
