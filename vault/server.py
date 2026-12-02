"""Indelix VAULT — off-host, append-only evidence store (separate trust domain). README §12.4.

* POST /v1/batches/{node}/{epoch}    SealedBox-encrypted JSONL → 201 + H(body); re-post with different
                                      content → 409 (and the attempt is logged). There is NO delete.
* GET  /v1/...                        auditor token required
* Syslog TCP receiver on :5140        snoopy command lines from the victim → /collector/cmd.log, which
                                      the `collector-01` Indelix agent seals and anchors.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socketserver
import threading
import time
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s vault %(levelname)s %(message)s")
log = logging.getLogger("vault")

DATA = Path(os.environ.get("VAULT_DIR", "/vault/data"))
CMD_LOG = Path(os.environ.get("COLLECTOR_LOG", "/collector/cmd.log"))
TOKEN = os.environ.get("AUDITOR_TOKEN", "indelix-demo-auditor-token")
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "180"))
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "5140"))

app = FastAPI(title="Indelix Vault", version="1.0")
_lock = threading.Lock()
_stats = {"batches": 0, "bytes": 0, "rejected": 0, "cmd_lines": 0, "started": time.time()}


def _audit(event: str, **kw) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    rec = {"ts": int(time.time() * 1000), "event": event, **kw}
    with open(DATA / "audit.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")
    log.warning("AUDIT %s %s", event, kw)


def _auth(authorization: str | None) -> None:
    if authorization != f"Bearer {TOKEN}":
        raise HTTPException(401, "auditor token required")


def _safe(part: str) -> str:
    if not part or any(c in part for c in "/\\.") or len(part) > 64:
        raise HTTPException(400, "bad path component")
    return part


def _append_only_write(path: Path, body: bytes, what: dict) -> Response:
    digest = hashlib.sha256(body).hexdigest()
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            old = path.read_bytes()
            if old == body:
                return JSONResponse({"status": "duplicate", "sha256": "0x" + digest}, status_code=200)
            _stats["rejected"] += 1
            _audit("OVERWRITE_REJECTED", **what, existing="0x" + hashlib.sha256(old).hexdigest(), attempted="0x" + digest)
            return JSONResponse({"error": "append-only: content for this key already exists", "sha256": "0x" + digest}, status_code=409)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(body)
        os.replace(tmp, path)
        _stats["batches"] += 1
        _stats["bytes"] += len(body)
    return JSONResponse({"status": "stored", "sha256": "0x" + digest}, status_code=201)


# ───────────────────────────── batches ─────────────────────────────
@app.post("/v1/batches/{node}/{epoch}")
async def post_batch(node: str, epoch: int, request: Request):
    body = await request.body()
    return _append_only_write(DATA / _safe(node) / "batches" / f"{epoch}.bin", body, {"kind": "batch", "node": node, "epoch": epoch})


@app.get("/v1/batches/{node}/{epoch}")
def get_batch(node: str, epoch: int, authorization: str | None = Header(None)):
    _auth(authorization)
    p = DATA / _safe(node) / "batches" / f"{epoch}.bin"
    if not p.exists():
        raise HTTPException(404, "no batch")
    return Response(p.read_bytes(), media_type="application/octet-stream")


@app.get("/v1/bulk/{node}")
def get_bulk(node: str, frm: int, to: int, authorization: str | None = Header(None)):
    """Many batches in one call: {epoch: hex(body)} — used by the auditor-mode verifier."""
    _auth(authorization)
    d = DATA / _safe(node) / "batches"
    out = {}
    for e in range(frm, min(to, frm + 5000) + 1):
        p = d / f"{e}.bin"
        if p.exists():
            out[str(e)] = p.read_bytes().hex()
    return out


@app.get("/v1/index/{node}")
def index(node: str, authorization: str | None = Header(None)):
    _auth(authorization)
    d = DATA / _safe(node) / "batches"
    eps = sorted(int(p.stem) for p in d.glob("*.bin")) if d.exists() else []
    return {"node": node, "count": len(eps), "first": eps[0] if eps else None, "last": eps[-1] if eps else None}


@app.get("/v1/has/{node}/{epoch}")
def has(node: str, epoch: int):
    """Existence only (no content) — lets an agent re-send batches the vault never received."""
    return {"has": (DATA / _safe(node) / "batches" / f"{epoch}.bin").exists()}


@app.get("/v1/time")
def server_time():
    """Off-host time reference for the agents' clock-offset measurement (demo stand-in for NIC/NPL NTP)."""
    return {"ms": int(time.time() * 1000)}


# ───────────────────────────── escrow & PQ seals ─────────────────────────────
@app.post("/v1/escrow/{node}/{commit}")
async def post_escrow(node: str, commit: str, request: Request):
    body = await request.body()
    return _append_only_write(DATA / _safe(node) / "escrow" / f"{_safe(commit)}.json", body, {"kind": "escrow", "node": node})


@app.get("/v1/escrow/{node}")
def get_escrow(node: str, authorization: str | None = Header(None)):
    _auth(authorization)
    d = DATA / _safe(node) / "escrow"
    return [json.loads(p.read_text()) for p in sorted(d.glob("*.json"))] if d.exists() else []


@app.post("/v1/pqseals/{node}/{frm}/{to}")
async def post_pqseal(node: str, frm: int, to: int, request: Request):
    body = await request.body()
    return _append_only_write(DATA / _safe(node) / "pqseals" / f"{frm}-{to}.json", body, {"kind": "pqseal", "node": node})


@app.get("/v1/pqseals/{node}")
def get_pqseals(node: str, authorization: str | None = Header(None)):
    _auth(authorization)  # README §12.4: every GET needs the auditor token
    d = DATA / _safe(node) / "pqseals"
    return [json.loads(p.read_text()) for p in sorted(d.glob("*.json"), key=lambda p: int(p.stem.split("-")[0]))] if d.exists() else []


# ───────────────────────────── audit & info ─────────────────────────────
@app.get("/v1/audit")
def audit(authorization: str | None = Header(None)):
    _auth(authorization)
    p = DATA / "audit.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines()[-500:] if l.strip()]


@app.get("/v1/info")
def info():
    return {"service": "indelix-vault", "appendOnly": True, "deleteRoute": False, "retentionDays": RETENTION_DAYS,
            "region": "IN (demo: local)", **_stats, "uptime": int(time.time() - _stats["started"])}


@app.api_route("/v1/{path:path}", methods=["DELETE", "PUT", "PATCH"])
async def refuse(path: str, request: Request):
    """There is no delete or overwrite. Attempts are refused AND recorded."""
    _stats["rejected"] += 1
    _audit("MUTATION_REFUSED", method=request.method, path="/v1/" + path, client=request.client.host if request.client else None)
    return JSONResponse({"error": f"{request.method} is not supported: the vault is append-only"}, status_code=405)


# ───────────────────────────── syslog receiver (S3) ─────────────────────────────
_RFC3164 = re.compile(r"^(<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+)?")


class _SyslogHandler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = self.client_address[0]
        log.info("syslog connection from %s", peer)
        for raw in self.rfile:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line:
                continue
            # Victim rsyslog uses template IndelixFwd: "<host> <tag>: <msg>". Tolerate RFC 3164 too.
            line = _RFC3164.sub("", line)
            recv_ms = int(time.time() * 1000)
            try:
                CMD_LOG.parent.mkdir(parents=True, exist_ok=True)
                with open(CMD_LOG, "a") as f:
                    f.write(f"{recv_ms} {line}\n")
                _stats["cmd_lines"] += 1
            except OSError as e:
                log.error("cannot write collector log: %s", e)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_syslog() -> None:
    srv = _Server(("0.0.0.0", SYSLOG_PORT), _SyslogHandler)
    threading.Thread(target=srv.serve_forever, name="syslog", daemon=True).start()
    log.info("syslog TCP receiver on :%d → %s", SYSLOG_PORT, CMD_LOG)


@app.on_event("startup")
def _startup():
    DATA.mkdir(parents=True, exist_ok=True)
    start_syslog()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8100")), log_level="warning")
