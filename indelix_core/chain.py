"""Ledger client for IndelixLedger.sol.

Single-submitter rule (§9.2): every account sends transactions from exactly ONE thread fed by a
FIFO queue. Transactions are signed locally with an explicit nonce and re-broadcast with the SAME
nonce on network failures, so an RPC outage never produces `nonce too low` or out-of-order epochs.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError

log = logging.getLogger("indelix.chain")

ANVIL_MNEMONIC = "test test test test test test test test test test test junk"  # public test mnemonic — demo only
ABI_PATH = Path(__file__).with_name("abi") / "IndelixLedger.json"

Account.enable_unaudited_hdwallet_features()

ROLE_ACCOUNTS = {"admin": 0, "victim-01": 1, "gateway-01": 2, "collector-01": 3, "watchtower": 4, "auditor": 5}


def demo_account(index: int):
    return Account.from_mnemonic(ANVIL_MNEMONIC, account_path=f"m/44'/60'/0'/0/{index}")


def load_artifact() -> dict[str, Any]:
    return json.loads(ABI_PATH.read_text())


def load_deployment(path: str | None = None, wait: float = 0) -> dict[str, Any]:
    p = Path(path or os.environ.get("DEPLOYMENT_FILE", "/shared/deployment.json"))
    deadline = time.time() + wait
    while True:
        if p.exists():
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError:
                pass
        if time.time() >= deadline:
            raise FileNotFoundError(f"deployment file not found: {p}")
        time.sleep(0.5)


def connect(rpc: str, timeout: float = 5) -> Web3:
    return Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": timeout}))


class Ledger:
    """Thin, typed wrapper around the contract (reads + signed writes)."""

    def __init__(self, rpc: str, address: str, private_key: str | None = None, timeout: float = 5):
        self.rpc = rpc
        self.w3 = connect(rpc, timeout)
        art = load_artifact()
        self.address = Web3.to_checksum_address(address)
        self.c = self.w3.eth.contract(address=self.address, abi=art["abi"])
        self.account = Account.from_key(private_key) if private_key else None
        self._nonce: int | None = None
        self._lock = threading.Lock()

    # ───────── reads ─────────
    def get_node(self, node_id: bytes) -> dict[str, Any]:
        n = self.c.functions.getNode(node_id).call()
        keys = ["signer", "genesisCommit", "pqPubKeyHash", "agentHash", "lastEpoch", "lastChainHash", "lastSeen",
                "maxSilence", "maxSkew", "silent", "silentSince", "exists"]
        return dict(zip(keys, n))

    def get_epoch(self, node_id: bytes, epoch: int) -> dict[str, Any]:
        e = self.c.functions.getEpoch(node_id, epoch).call()
        return dict(zip(["merkleRoot", "count", "chainHash", "hostTsSec", "blockTs"], e))

    def get_epoch_range(self, node_id: bytes, frm: int, to: int) -> list[dict[str, Any]]:
        out = []
        while frm <= to:
            hi = min(to, frm + 299)
            for i, e in enumerate(self.c.functions.getEpochRange(node_id, frm, hi).call()):
                out.append(dict(zip(["merkleRoot", "count", "chainHash", "hostTsSec", "blockTs"], e), epoch=frm + i))
            frm = hi + 1
        return out

    def era_start(self, node_id: bytes, genesis_commit: bytes) -> int:
        return self.c.functions.eraStart(node_id, genesis_commit).call()

    def node_ids(self) -> list[bytes]:
        return self.c.functions.getNodeIds().call()

    # ───────── writes ─────────
    def _next_nonce(self) -> int:
        if self._nonce is None:
            self._nonce = self.w3.eth.get_transaction_count(self.account.address, "pending")
        return self._nonce

    def resync_nonce(self) -> None:
        self._nonce = None

    def transact(self, fn, gas: int = 1_500_000, retry_until: float | None = None) -> dict[str, Any]:
        """Sign with an explicit nonce and send; re-broadcast the same signed tx on network errors.

        Raises ContractLogicError for reverts (detected before broadcast via eth_call).
        """
        if not self.account:
            raise RuntimeError("read-only ledger client")
        with self._lock:
            # Pre-flight: surface contract reverts instead of burning a nonce.
            fn.call({"from": self.account.address})
            nonce = self._next_nonce()
            tx = fn.build_transaction({
                "from": self.account.address, "nonce": nonce, "gas": gas,
                "gasPrice": Web3.to_wei(3, "gwei"), "chainId": self.chain_id,
            })
            signed = self.account.sign_transaction(tx)
            raw = signed.raw_transaction
            txh = signed.hash
            while True:
                try:
                    try:
                        self.w3.eth.send_raw_transaction(raw)
                    except ValueError as e:  # already known / nonce too low → it was already accepted
                        msg = str(e).lower()
                        if "already" not in msg and "nonce too low" not in msg:
                            raise
                    rcpt = self.w3.eth.wait_for_transaction_receipt(txh, timeout=15, poll_latency=0.05)
                    self._nonce = nonce + 1
                    return rcpt
                except ContractLogicError:
                    raise
                except Exception as e:  # network down → wait and re-broadcast the SAME signed tx
                    if retry_until is not None and time.time() > retry_until:
                        raise
                    log.warning("ledger unreachable (%s); retrying tx nonce=%s", type(e).__name__, nonce)
                    time.sleep(0.5)

    @property
    def chain_id(self) -> int:
        if not hasattr(self, "_chain_id"):
            self._chain_id = self.w3.eth.chain_id
        return self._chain_id


@dataclass(order=True)
class _Job:
    seq: int
    fn: Callable[[], Any] = field(compare=False)
    label: str = field(compare=False, default="")


class Submitter(threading.Thread):
    """Exactly one transaction-submitting thread per account, strictly FIFO."""

    def __init__(self, name: str = "submitter"):
        super().__init__(name=name, daemon=True)
        self.q: "queue.Queue[_Job]" = queue.Queue()
        self._seq = 0
        self.last_error: str | None = None
        self.sent = 0

    def submit(self, fn: Callable[[], Any], label: str = "") -> None:
        self._seq += 1
        self.q.put(_Job(self._seq, fn, label))

    def backlog(self) -> int:
        return self.q.qsize()

    def run(self) -> None:
        while True:
            job = self.q.get()
            while True:
                try:
                    job.fn()
                    self.sent += 1
                    self.last_error = None
                    break
                except ContractLogicError as e:
                    self.last_error = f"{job.label}: revert {e}"
                    log.error("tx %s reverted: %s", job.label, e)
                    break  # a revert will not succeed on retry; caller-side hooks resync state
                except Exception as e:
                    self.last_error = f"{job.label}: {type(e).__name__}: {e}"
                    log.warning("tx %s failed (%s); retrying in order", job.label, e)
                    time.sleep(0.5)
