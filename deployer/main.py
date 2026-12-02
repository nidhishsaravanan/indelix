"""Deployer + registrar (admin role, Anvil account #0).

1. Waits for the chain, deploys IndelixLedger, grants watchtower (#4) and auditor (#5) roles.
2. Generates the AUDITOR's X25519 key pair: public half → /shared/deployment.json (every agent seals
   K0 to it); secret half → /auditor/auditor.json, a volume mounted ONLY into auditor-side services
   (API in auditor mode, watchtower) — never into the victim.
3. Serves POST /register: registerNode for a new node, resetNode (public NodeReset event) for a node
   that lost its state. Registration is an admin action; the agent cannot register itself.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from nacl.public import PrivateKey
from pydantic import BaseModel
from web3 import Web3

from indelix_core import crypto as C
from indelix_core.chain import ROLE_ACCOUNTS, Ledger, connect, demo_account, load_artifact

logging.basicConfig(level=logging.INFO, format="%(asctime)s deployer %(levelname)s %(message)s")
log = logging.getLogger("deployer")

RPC = os.environ.get("RPC_URL", "http://chain:8545")
PUBLIC_RPC = os.environ.get("PUBLIC_RPC", "http://localhost:8545")
SHARED = Path(os.environ.get("SHARED_DIR", "/shared"))
AUDITOR_DIR = Path(os.environ.get("AUDITOR_DIR", "/auditor"))

app = FastAPI(title="Indelix registrar")
state: dict = {}


def deploy() -> dict:
    w3 = connect(RPC)
    while True:
        try:
            if w3.eth.chain_id:
                break
        except Exception:
            log.info("waiting for chain at %s", RPC)
            time.sleep(1)
    dep_file = SHARED / "deployment.json"
    if dep_file.exists():
        dep = json.loads(dep_file.read_text())
        if w3.eth.get_code(Web3.to_checksum_address(dep["contract"])) not in (b"", None) and (AUDITOR_DIR / "auditor.json").exists():
            log.info("reusing deployment %s", dep["contract"])
            return dep
    admin = demo_account(ROLE_ACCOUNTS["admin"])
    art = load_artifact()
    c = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
    tx = c.constructor().build_transaction({"from": admin.address, "nonce": w3.eth.get_transaction_count(admin.address),
                                            "gas": 6_000_000, "gasPrice": Web3.to_wei(3, "gwei"), "chainId": w3.eth.chain_id})
    rcpt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(admin.sign_transaction(tx).raw_transaction))
    address = rcpt.contractAddress
    led = Ledger(RPC, address, admin.key.hex())
    wt, au = demo_account(ROLE_ACCOUNTS["watchtower"]), demo_account(ROLE_ACCOUNTS["auditor"])
    led.transact(led.c.functions.setWatchtower(wt.address, True))
    led.transact(led.c.functions.setAuditor(au.address, True))

    sk = PrivateKey.generate()
    AUDITOR_DIR.mkdir(parents=True, exist_ok=True)
    (AUDITOR_DIR / "auditor.json").write_text(json.dumps({"x25519Secret": bytes(sk).hex(), "x25519Public": bytes(sk.public_key).hex(),
                                                          "note": "Auditor escrow key — demo custody. Production: HSM / Shamir 2-of-3."}))
    dep = {"chainId": w3.eth.chain_id, "rpc": RPC, "publicRpc": PUBLIC_RPC, "contract": address, "deployBlock": rcpt.blockNumber,
           "deployTx": rcpt.transactionHash.hex(), "deployId": secrets.token_hex(8), "auditorPub": bytes(sk.public_key).hex(),
           "accounts": {k: demo_account(v).address for k, v in ROLE_ACCOUNTS.items()}, "deployedAt": int(time.time())}
    SHARED.mkdir(parents=True, exist_ok=True)
    tmp = SHARED / ".deployment.json.tmp"
    tmp.write_text(json.dumps(dep, indent=1))
    os.replace(tmp, dep_file)
    log.info("IndelixLedger deployed at %s (block %s)", address, rcpt.blockNumber)
    return dep


class RegisterReq(BaseModel):
    node: str
    signer: str
    genesisCommit: str
    pqPubKeyHash: str
    agentHash: str
    maxSilence: int = 5
    maxSkew: int = 10


@app.post("/register")
def register(req: RegisterReq):
    dep = state["dep"]
    led: Ledger = state["ledger"]
    nid = C.node_id_bytes32(req.node)
    node = led.get_node(nid)
    args = (nid, Web3.to_checksum_address(req.signer), C.unhx(req.genesisCommit), C.unhx(req.pqPubKeyHash), C.unhx(req.agentHash))
    try:
        if node["exists"]:
            rcpt = led.transact(led.c.functions.resetNode(*args))
            action = "NodeReset (new key era, history kept, public event)"
        else:
            rcpt = led.transact(led.c.functions.registerNode(*args, req.maxSilence, req.maxSkew))
            action = "NodeRegistered"
    except Exception as e:
        raise HTTPException(500, f"registration failed: {e}")
    log.info("%s → %s", req.node, action)
    return {"action": action, "tx": rcpt.transactionHash.hex(), "contract": dep["contract"]}


@app.get("/health")
def health():
    return {"ok": True, "contract": state.get("dep", {}).get("contract")}


@app.on_event("startup")
def startup():
    dep = deploy()
    state["dep"] = dep
    state["ledger"] = Ledger(RPC, dep["contract"], demo_account(ROLE_ACCOUNTS["admin"]).key.hex())


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=7000, log_level="warning")
