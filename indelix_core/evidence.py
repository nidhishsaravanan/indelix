"""Evidence loaders shared by the SOC API, watchtower, bundle builder and acceptance checks.

* HostStore   — the (attackable) local store of a node: epoch-<t>.jsonl + epochs.jsonl (README §12.1, §12.3)
* VaultReader — the off-host append-only vault, read in AUDITOR mode (token + X25519 secret)
* Escrow      — auditor-side K0 recovery → per-era key schedules (VALID-LATE / forward-integrity checks)
* ChainCache  — on-chain epochs (immutable once anchored → cached)
"""
from __future__ import annotations

import base64
import json
import os
import threading
from pathlib import Path
from typing import Any

import requests
from nacl.public import PrivateKey, SealedBox

from . import crypto as C
from .verify import decrypt_batch


class HostStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def epoch_path(self, e: int) -> Path:
        return self.root / f"epoch-{e}.jsonl"

    def signature(self, e: int) -> tuple[int, int] | None:
        try:
            st = os.stat(self.epoch_path(e))
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def read_epoch(self, e: int) -> list[dict] | None:
        try:
            text = self.epoch_path(e).read_text()
        except OSError:
            return None
        out = []
        for line in text.splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    out.append({"seq": None, "line": line, "salt": "0x" + "00" * 16, "corrupt": True})
        return out

    def headers(self) -> dict[int, dict]:
        out = {}
        try:
            for line in (self.root / "epochs.jsonl").read_text().splitlines():
                try:
                    h = json.loads(line)
                    out[h["epoch"]] = h
                except Exception:
                    pass
        except OSError:
            pass
        return out

    def status(self) -> dict | None:
        try:
            return json.loads((self.root / "status.json").read_text())
        except Exception:
            return None

    def exists(self) -> bool:
        return self.root.exists() and any(self.root.glob("epoch-*.jsonl"))


class VaultReader:
    def __init__(self, url: str, token: str, auditor_sk: bytes | None):
        self.url = url.rstrip("/")
        self.h = {"Authorization": f"Bearer {token}"}
        self.sk = auditor_sk
        self.cache: dict[tuple[str, int], tuple[dict, list[dict]]] = {}
        self.lock = threading.Lock()
        self.s = requests.Session()

    def prefetch(self, node: str, frm: int, to: int) -> None:
        if self.sk is None:
            return
        missing = [e for e in range(frm, to + 1) if (node, e) not in self.cache]
        if not missing:
            return
        lo, hi = missing[0], missing[-1]
        r = self.s.get(f"{self.url}/v1/bulk/{node}", params={"frm": lo, "to": hi}, headers=self.h, timeout=10)
        r.raise_for_status()
        with self.lock:
            for k, v in r.json().items():
                try:
                    self.cache[(node, int(k))] = decrypt_batch(bytes.fromhex(v), self.sk)
                except Exception:
                    pass

    def epoch(self, node: str, e: int) -> tuple[dict, list[dict]] | None:
        if (node, e) not in self.cache:
            try:
                self.prefetch(node, e, e)
            except Exception:
                return None
        return self.cache.get((node, e))

    def escrow(self, node: str) -> list[dict]:
        r = self.s.get(f"{self.url}/v1/escrow/{node}", headers=self.h, timeout=5)
        r.raise_for_status()
        return r.json()

    def pqseals(self, node: str) -> list[dict]:
        r = self.s.get(f"{self.url}/v1/pqseals/{node}", headers=self.h, timeout=5)
        r.raise_for_status()
        return r.json()

    def audit(self) -> list[dict]:
        r = self.s.get(f"{self.url}/v1/audit", headers=self.h, timeout=5)
        r.raise_for_status()
        return r.json()

    def info(self) -> dict:
        return self.s.get(f"{self.url}/v1/info", timeout=3).json()


class Escrow:
    """Auditor mode: open the sealed K0 of each key era and derive S_t for any epoch."""

    def __init__(self, auditor_sk: bytes):
        self.box = SealedBox(PrivateKey(auditor_sk))
        self.eras: dict[str, list[tuple[int, C.KeySchedule, dict]]] = {}

    def load(self, node: str, escrow_records: list[dict]) -> None:
        eras = []
        for rec in escrow_records:
            k0 = self.box.decrypt(base64.b64decode(rec["sealedK0"]))
            if C.genesis_commit(k0) != C.unhx(rec["genesisCommit"]):
                continue  # escrow does not match its commitment → ignore
            eras.append((int(rec["eraStart"]), C.KeySchedule(k0, int(rec["eraStart"])), rec))
        self.eras[node] = sorted(eras, key=lambda x: x[0])

    def seal_key(self, node: str, epoch: int) -> bytes | None:
        best = None
        for start, ks, _ in self.eras.get(node, []):
            if start <= epoch:
                best = ks
        return best.seal_key(epoch) if best else None

    def records(self, node: str) -> list[dict]:
        return [rec for _, _, rec in self.eras.get(node, [])]


class ChainCache:
    def __init__(self, ledger):
        self.ledger = ledger
        self.epochs: dict[bytes, dict[int, dict]] = {}

    def range(self, node_id: bytes, frm: int, to: int) -> list[dict]:
        have = self.epochs.setdefault(node_id, {})
        missing = [e for e in range(frm, to + 1) if e not in have]
        if missing:
            for ep in self.ledger.get_epoch_range(node_id, missing[0], missing[-1]):
                if ep["blockTs"]:
                    have[ep["epoch"]] = ep
        return [have[e] for e in range(frm, to + 1) if e in have]


def load_auditor_secret(path: str = "/auditor/auditor.json") -> bytes | None:
    try:
        return bytes.fromhex(json.loads(Path(path).read_text())["x25519Secret"])
    except Exception:
        return None
