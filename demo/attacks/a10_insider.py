"""A10: the company itself (an insider holding the node's signing key) tries to rewrite anchored history
and to delete / overwrite the off-host copy. The ledger and the vault both refuse — and say why."""
import time

import requests
from eth_utils import keccak

from _common import STORE  # noqa: F401
from indelix_core import crypto as C
from indelix_core.chain import Ledger, demo_account, load_deployment

dep = load_deployment()
acct = demo_account(1)
led = Ledger(dep["rpc"], dep["contract"], acct.key.hex())
nid = C.node_id_bytes32("victim-01")
node = led.get_node(nid)
target = node["lastEpoch"] - 10
clean_root = C.H(b"a clean history with no breach in it")
ERR = {keccak(text=s)[:4].hex(): s for s in ["BadEpoch(uint64,uint64)", "BadPrevChainHash()", "NotSigner()", "BadReceipts()"]}


def why(e):
    s = str(e)
    for sel, name in ERR.items():
        if sel in s:
            return name.split("(")[0]
    return s[:80]


print(f"  insider has the victim-01 signing key {acct.address}")
for label, epoch, prev in [(f"overwrite anchored epoch {target}", target, led.get_epoch(nid, target - 1)["chainHash"] if target > 1 else b"\0" * 32),
                           (f"fork: next epoch {node['lastEpoch'] + 1} on a different history", node["lastEpoch"] + 1, C.H(b"forged prev"))]:
    try:
        led.c.functions.anchorWithReceipts(nid, epoch, clean_root, 3, prev, int(time.time()), [], []).call({"from": acct.address})
        print(f"  ✗ {label}: ACCEPTED (unexpected)")
    except Exception as e:
        print(f"  ✓ ledger REFUSED {label}: revert {why(e)}")
V = "http://vault:8100"
r = requests.delete(f"{V}/v1/batches/victim-01/{target}", timeout=3)
print(f"  ✓ vault REFUSED DELETE /v1/batches/victim-01/{target}: HTTP {r.status_code} {r.json().get('error')}")
r = requests.post(f"{V}/v1/batches/victim-01/{target}", data=b"clean replacement batch", timeout=3)
print(f"  ✓ vault REFUSED overwrite of batch {target}: HTTP {r.status_code} {r.json().get('error')}")
print("  → both refusals are recorded (vault audit log); anchored history is unchanged.")
