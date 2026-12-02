"""Phase 0 smoke test 4: one anchorWithReceipts round-trip from Python in < 200 ms, and block
timestamps that do not drift ahead of wall-clock time under sustained load."""
import os, sys, time, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from web3 import Web3
from indelix_core.chain import Ledger, demo_account, load_artifact, connect
from indelix_core import crypto

rpc = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18545"
w3 = connect(rpc)
art = load_artifact()
admin = demo_account(0)
C = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
tx = C.constructor().build_transaction({"from": admin.address, "nonce": w3.eth.get_transaction_count(admin.address), "gas": 5_000_000, "gasPrice": Web3.to_wei(3, "gwei"), "chainId": 31337})
r = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(admin.sign_transaction(tx).raw_transaction))
addr = r.contractAddress
print("deployed at", addr)

adm = Ledger(rpc, addr, admin.key.hex())
nodes = {}
for i, name in [(1, "victim-01"), (2, "gateway-01"), (3, "collector-01")]:
    nid = crypto.node_id_bytes32(name)
    adm.transact(adm.c.functions.registerNode(nid, demo_account(i).address, b"\x01" * 32, b"\x00" * 32, b"\x00" * 32, 5, 10))
    nodes[name] = (nid, Ledger(rpc, addr, demo_account(i).key.hex()))

lat, prev = [], {n: b"\x00" * 32 for n in nodes}
t_start = time.time()
for epoch in range(1, 31):  # 30 s worth of epochs for 3 nodes, as fast as possible
    for name, (nid, led) in nodes.items():
        root = crypto.H(f"{name}{epoch}".encode())
        t0 = time.perf_counter()
        leaves = [crypto.H(b"r")] if epoch == 5 else []
        kinds = [1] if epoch == 5 else []
        rc = led.transact(led.c.functions.anchorWithReceipts(nid, epoch, root, 1, prev[name], int(time.time()), leaves, kinds))
        lat.append((time.perf_counter() - t0) * 1000)
        prev[name] = crypto.chain_hash(prev[name], nid, epoch, root, 1)
elapsed = time.time() - t_start
blk = w3.eth.get_block("latest")
drift = blk.timestamp - int(time.time())
skews = led.c.events.ClockSkew().get_logs(from_block=0)
onchain = nodes["victim-01"][1].get_node(nodes["victim-01"][0])
print(f"90 anchors in {elapsed:.2f}s  latency median={statistics.median(lat):.1f}ms p95={sorted(lat)[int(len(lat)*.95)]:.1f}ms max={max(lat):.1f}ms")
print(f"latest block ts drift vs wall clock: {drift}s   ClockSkew events: {len(skews)}")
print(f"chain-hash recomputed == on-chain: {onchain['lastChainHash'] == prev['victim-01']}")
ok = statistics.median(lat) < 200 and abs(drift) <= 2 and len(skews) == 0 and onchain['lastChainHash'] == prev['victim-01']
print("SMOKE4", "PASS" if ok else "FAIL")
