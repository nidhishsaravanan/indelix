"""Indelix SOC API — FastAPI. README §14 Phase 4.

GET  /api/state              everything the dashboard needs, in one poll
GET  /api/nodes /api/timeline /api/alerts /api/receipts /api/incidents /api/findings
GET  /api/epochs/{node}      epoch strip;  GET /api/epoch/{node}/{e}  records + Merkle proofs + tx
POST /api/attacks/{id}       run a real attack as root inside the victim; GET /api/attacks/runs/{run} → live checklist
POST /api/demo/{action}      restart-agent | heal
POST /api/restore/{rid}/apply  write the vault-restored lines back to the victim (<file>.restored)
POST /api/bundle             build .indelix.json  →  GET /api/bundle/{sha}
GET  /api/cert-63  /api/certin-draft  /api/cbom  /api/evidence
"""
from __future__ import annotations

import io
import json
import logging
import os
import tarfile
import threading
import time
import uuid
from pathlib import Path

import docker
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from indelix_core import crypto as C
from indelix_core import merkle
from indelix_core import verify as V

from . import legal
from .engine import NODES, Engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s api %(levelname)s %(message)s")
log = logging.getLogger("api")

app = FastAPI(title="Indelix SOC API", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# README §14 Phase 4 names the endpoints without a prefix (/nodes, /timeline, …). Serve them exactly as named;
# the dashboard uses the same handlers under /api/ (one origin behind nginx).
SPEC_PATHS = ("/ledger", "/nodes", "/timeline", "/alerts", "/receipts", "/findings", "/bundle", "/certin-draft", "/cert-63", "/cbom",
              "/incidents", "/epochs", "/epoch", "/state", "/attacks", "/health")


@app.middleware("http")
async def spec_paths(request, call_next):
    p = request.scope["path"]
    if p.startswith(SPEC_PATHS) and not p.startswith("/api/"):
        request.scope["path"] = "/api" + p
    return await call_next(request)

BUNDLES = Path(os.environ.get("BUNDLE_DIR", "/bundles"))
VERIFIER = Path(os.environ.get("VERIFIER_HTML", "/opt/indelix/verifier/index.html"))
EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/opt/indelix/docs/evidence"))
engine: Engine | None = None
_wt_cache = {"t": 0, "v": None}
_last_bundle: dict = {}
runs: dict[str, dict] = {}

# ───────────────────────────── attack catalogue (§15.1) ─────────────────────────────
ATTACKS = [
    {"id": "a01", "script": "a01_edit.sh", "name": "Edit a line", "cmd": "sed -i '/203.0.113.9/d' /var/log/app/app.log",
     "mitre": "T1685.006 · T1565.001", "story": "Remove my IP from the application log.",
     "defeats": "Edits inside a naive 5-minute hash window are free.",
     "expect": [("receipt:LOG_EDIT@collector-01", "Command receipt: who ran sed -i (collector)"),
                ("receipt:LOG_EDIT@victim-01", "File-effect receipt: app.log replaced (victim S1)"),
                ("restore", "Erased lines restored from the vault, verified against the chain")]},
    {"id": "a02", "script": "a02_truncate.sh", "name": "Truncate", "cmd": "truncate -s 0 /var/log/auth.log",
     "mitre": "T1685.006 (T1070.002)", "story": "Empty the auth log.", "defeats": "The empty file hashes 'validly'.",
     "expect": [("receipt:LOG_TRUNCATE@collector-01", "Command receipt (collector)"), ("receipt:LOG_TRUNCATE@victim-01", "Truncation detected (victim S1)"),
                ("restore", "Every truncated line restored from the vault")]},
    {"id": "a03", "script": "a03_wipe.sh", "name": "Wipe everything", "cmd": "rm -rf /var/log/* /var/lib/indelix/*",
     "mitre": "T1685.006 · T1070.004", "story": "Delete every log and every local seal.", "defeats": "Detected, but content gone and no attribution.",
     "expect": [("receipt:LOG_DELETE@collector-01", "Command receipt: rm -rf by root (collector)"), ("receipt:LOG_DELETE@victim-01", "Deletions detected (victim S1)"),
                ("status:RESTORED@victim-01", "Deleted epochs restored from the vault"), ("restore", "Deleted log lines restored")]},
    {"id": "a04", "script": "a04_kill.sh", "name": "Kill the logger", "cmd": "pkill -9 -f indelix-agent",
     "mitre": "T1685 (T1562.001)", "story": "Kill the Indelix agent.", "defeats": "The chain shows nothing; silence is not proof.",
     "expect": [("receipt:LOGGER_KILL@collector-01", "pkill receipt anchored BEFORE the silence (collector)"),
                ("event:SilenceBreach@victim-01", "SilenceBreach recorded on-chain (permissionless)"), ("certin", "CERT-In 6-hour clock running")]},
    {"id": "a05", "script": "a05_netblock.sh", "name": "Block telemetry", "cmd": "iptables -A OUTPUT -p tcp --dport 8545 -j DROP",
     "mitre": "T1686 (T1562.004)", "story": "Cut the host off from the ledger for 20 s.", "defeats": "Same as killing the agent.",
     "expect": [("receipt:TELEMETRY_BLOCK@collector-01", "iptables receipt (collector)"), ("event:SilenceBreach@victim-01", "Silence recorded on-chain"),
                ("event:SilenceEnded@victim-01", "Host reconnects; blind window closed"), ("late:VALID_LATE@victim-01", "Buffered epochs verify as VALID-LATE (auditor mode)")]},
    {"id": "a06", "script": "a06_keytheft.sh", "name": "Steal the key", "cmd": "read state.enc → forge an earlier epoch",
     "mitre": "Forward integrity", "story": "Use today's key to rewrite yesterday.", "defeats": "On-box keys make forgeries look valid.",
     "expect": [("status:TAMPERED@victim-01", "Forged epoch's root ≠ anchored root"), ("finding:FORWARD_INTEGRITY_VIOLATION", "Tags made with a later key → FORWARD_INTEGRITY_VIOLATION"),
                ("finding:MODIFIED", "Exact modified line located; original from vault")]},
    {"id": "a07", "script": "a07_suppress.sh", "name": "Suppress my login", "cmd": "hook logger + POST /admin/login",
     "mitre": "T1685 (T1562.006)", "story": "Hook the logger so my admin login never appears.", "defeats": "Every crypto-only scheme accepts post-compromise lies.",
     "simulated": True, "expect": [("event:CorrelationAlert@victim-01", "GHOST_SESSION: gateway witness saw it, host didn't log it")]},
    {"id": "a08", "script": "a08_clock.sh", "name": "Falsify time", "cmd": "date -s '-1 hour'", "mitre": "T1070.006",
     "story": "Move the clock back one hour.", "defeats": "Timeline and the 6-hour clock manipulated.", "simulated": True,
     "expect": [("receipt:CLOCK_CHANGE@collector-01", "date -s attempt receipt (collector)"), ("receipt:CLOCK_CHANGE@victim-01", "Clock change receipt (SIMULATED offset)"),
                ("event:ClockSkew@victim-01", "ClockSkew on-chain: host time ≠ consensus time")]},
    {"id": "a09", "script": "a09_regenerate.sh", "name": "Regenerate logs", "cmd": "write a fake clean log + re-seal the store",
     "mitre": "T1565.001", "story": "Replace history with a plausible fake.", "defeats": "On-box keys make fakes look valid.",
     "expect": [("receipt:LOG_EDIT@victim-01", "Log replacement detected (victim S1)"), ("status:TAMPERED@victim-01", "Re-sealed epochs ≠ anchored roots"),
                ("finding:INJECTED", "Injected records flagged"), ("finding:FORWARD_INTEGRITY_VIOLATION", "Forged tags detected")]},
    {"id": "a10", "script": "a10_insider.sh", "name": "Insider rewrite", "cmd": "re-anchor a 'clean' epoch · DELETE from vault",
     "mitre": "Insider (A10)", "story": "The company itself rewrites the evidence.", "defeats": "The breached party controls the evidence.",
     "expect": [("output:ledger REFUSED", "Ledger refuses the rewrite (revert)"), ("vault", "Vault refuses DELETE / overwrite (recorded)")]},
    {"id": "a11", "script": "a11_history.sh", "name": "Erase history", "cmd": "history -c; unset HISTFILE; rm ~/.bash_history",
     "mitre": "T1070.003", "story": "Erase my shell history.", "defeats": "Not covered at all by log hashing.",
     "expect": [("receipt:HISTORY_CLEAR@collector-01", "history -c / rm receipts (collector)"), ("receipt:HISTORY_CLEAR@victim-01", "History file deletion (victim S1)")]},
]
ATTACK_BY_ID = {a["id"]: a for a in ATTACKS}


def _docker():
    return docker.from_env()


def _container(service: str):
    c = _docker().containers.list(filters={"label": ["com.docker.compose.project=indelix", f"com.docker.compose.service={service}"]})
    if not c:
        raise HTTPException(503, f"{service} container not running")
    return c[0]


def _eng() -> Engine:
    if engine is None:
        raise HTTPException(503, "engine starting")
    return engine


def _watchtower():
    if time.time() - _wt_cache["t"] > 2:
        try:
            _wt_cache["v"] = requests.get("http://watchtower:7100/status", timeout=1).json()
        except Exception:
            _wt_cache["v"] = None
        _wt_cache["t"] = time.time()
    return _wt_cache["v"]


# ───────────────────────────── state ─────────────────────────────
@app.get("/api/health")
def health():
    return {"ok": engine is not None, "stats": engine.stats if engine else None}


@app.get("/api/state")
def state():
    e = _eng()
    with e.lock:
        incidents = e.incidents()
        return {
            "now": time.time(), "demoMode": os.environ.get("DEMO_MODE", "1") == "1",
            "chain": {"head": e.from_block - 1, "contract": e.dep["contract"], "chainId": e.dep["chainId"], "rpc": e.dep.get("publicRpc")},
            "nodes": [e.node_state.get(n) for n in NODES if e.node_state.get(n)],
            "counters": e.counters(), "certin": e.certin(),
            "epochs": {n: e.epoch_cells(n, 96) for n in NODES},
            "receipts": e.receipts[-14:][::-1],
            "alerts": e.alerts()[-20:][::-1],
            "incidents": [{k: v for k, v in i.items() if k != "receipts"} | {"receiptIds": [r["id"] for r in i["receipts"]]} for i in incidents[-8:][::-1]],
            "watchtower": _watchtower(), "vault": getattr(e, "vault_info", None), "engine": e.stats,
            "auditorMode": e.sk is not None,
        }


@app.get("/api/nodes")
def nodes():
    e = _eng()
    return [e.node_state.get(n) for n in NODES]


@app.get("/api/receipts")
def receipts(limit: int = 200):
    return _eng().receipts[-limit:][::-1]


@app.get("/api/incidents")
def incidents():
    return _eng().incidents()[::-1]


@app.get("/api/alerts")
def alerts():
    return _eng().alerts()[::-1]


@app.get("/api/findings")
def findings():
    return _eng().findings()[::-1]


@app.get("/api/timeline")
def timeline(limit: int = 300):
    e = _eng()
    items = [{"t": r["tsMs"] / 1000, "type": "receipt", "title": r["title"], "node": r["witness"], "kind": r["kind"],
              "text": r.get("command") or r.get("path") or "", "severity": "critical" if r["kind"] != "MAINTENANCE" else "info"} for r in e.receipts]
    items += [{"t": a["ts"], "type": "alert", "title": a["title"], "node": a.get("node"), "text": a["text"], "severity": a["severity"]} for a in e.alerts()]
    for f in e.findings():
        items.append({"t": f["blockTs"], "type": "finding", "title": f"{f['status']} epoch {f['epoch']}", "node": f["node"],
                      "text": ", ".join(f"{k}×{v}" for k, v in f["kinds"].items()), "severity": "high"})
    return sorted(items, key=lambda x: x["t"])[-limit:][::-1]


@app.get("/api/epochs/{node}")
def epochs(node: str, limit: int = 120):
    return _eng().epoch_cells(node, limit)


@app.get("/api/epoch/{node}/{epoch}")
def epoch_detail(node: str, epoch: int):
    e = _eng()
    a = e.anchors.get(node, {}).get(epoch)
    if not a:
        raise HTTPException(404, "epoch not anchored")
    r = e.results[node].get(epoch)
    host = e.stores[node].read_epoch(epoch)
    got = e.vault.epoch(node, epoch) if e.vault else None
    recs = (got[1] if got else None) or host or []
    out_recs = []
    if recs:
        try:
            srt = sorted(recs, key=lambda x: x["seq"])
            leaves = [C.recompute_leaf(x) for x in srt]
            for i, x in enumerate(srt):
                out_recs.append({**{k: x.get(k) for k in ("seq", "src", "ts", "line", "rk", "salt", "leaf", "tag", "mitre", "ntp_off")},
                                 "proof": [C.hx(p) for p in merkle.inclusion_proof(i, leaves)], "index": i})
        except Exception:
            out_recs = recs
    header = got[0] if got else None
    return {"node": node, "anchor": a, "result": r.to_json() if r else None, "records": out_recs, "header": header,
            "hostPresent": host is not None, "vaultPresent": got is not None, "treeSize": len(out_recs)}


@app.get("/api/ledger")
def ledger():
    """The blockchain view: each witness's latest linked fingerprints, recent blocks and what they contain."""
    e = _eng()
    with e.lock:
        chains = {}
        for node, anchors in e.anchors.items():
            items = []
            for k in sorted(anchors)[-6:]:
                a = anchors[k]
                r = e.results[node].get(k)
                items.append({**a, "prevChainHash": (anchors.get(k - 1) or {}).get("chainHash", "0x" + "00" * 32),
                              "status": r.status if r else "PENDING",
                              "receipts": sum(1 for x in e.receipts if x["witness"] == node and x["epoch"] == k)})
            chains[node] = items
        blocks: dict[int, dict] = {}

        def put(block, ts, item):
            blocks.setdefault(block, {"block": block, "ts": ts, "items": []})["items"].append(item)

        for node, anchors in e.anchors.items():
            for a in list(anchors.values())[-40:]:
                put(a["block"], a["blockTs"], {"type": "Anchored", "node": node, "epoch": a["epoch"], "count": a["count"], "root": a["root"]})
        for r in e.receipts[-80:]:
            put(r["block"], r["blockTs"], {"type": "TamperReceipt", "node": r["witness"], "kind": r["kind"], "title": r["title"]})
        for ev in e.events[-120:]:
            if ev["event"] in ("SilenceBreach", "SilenceEnded", "CorrelationAlert", "ClockSkew", "NodeRegistered", "NodeReset"):
                put(ev["block"], ev["ts"], {"type": ev["event"], "node": ev.get("node")})
        recent = sorted(blocks.values(), key=lambda b: -b["block"])[:14]
        counts = {"anchors": sum(len(a) for a in e.anchors.values()), "receipts": len(e.receipts),
                  "silences": sum(ev["event"] == "SilenceBreach" for ev in e.events),
                  "ghosts": len({ev["evidenceHash"] for ev in e.events if ev["event"] == "CorrelationAlert"})}
        signers = {n: s.get("signer") for n, s in e.node_state.items()}
        return {"contract": e.dep["contract"], "chainId": e.dep["chainId"], "rpc": e.dep.get("publicRpc"), "head": e.from_block - 1,
                "deployBlock": e.dep.get("deployBlock"), "chains": chains, "blocks": recent, "counts": counts,
                "vault": getattr(e, "vault_info", None), "signers": signers}


# ───────────────────────────── attacks ─────────────────────────────
@app.get("/api/attacks")
def attacks():
    return [{k: v for k, v in a.items() if k != "expect"} | {"expect": [{"key": k, "label": l} for k, l in a["expect"]]} for a in ATTACKS]


def _check(e: Engine, key: str, t0: float, run: dict) -> float | None:
    """Has expectation `key` been observed since t0? Returns seconds-after-start of first evidence."""
    kind, _, rest = key.partition(":")
    what, _, node = rest.partition("@")
    # Times are when the SOC first OBSERVED on-chain evidence (wall clock of the off-host API), never the
    # victim's own clock — which the attacker controls (a08).
    if kind == "receipt":
        for r in e.receipts:
            if r["kind"] == what and r["witness"] == node and r["seen"] >= t0:
                return r["seen"] - t0
    elif kind == "event":
        for ev in e.events:
            if ev["event"] == what and ev.get("node") == node and ev["seen"] >= t0:
                return ev["seen"] - t0
    elif kind in ("status", "finding"):
        times = [t for (n, _ep, label), t in e.flag_times.items() if label == what and t >= t0 and (not node or n == node)]
        if times:
            return min(times) - t0
    elif kind == "late":
        for ep, res in e.results.get(node, {}).items():
            if res.late_status == what and res.block_ts >= t0:
                return max(0.0, res.block_ts - t0)
    elif key == "restore":
        for r in e.receipts:
            if r["seen"] >= t0 and (r.get("restore") or {}).get("erased"):
                return r["seen"] - t0
    elif key == "certin":
        c = e.certin()
        if c.get("started"):
            return max(0.0, c["noticedAt"] - t0)
    elif key == "vault":
        for a in e.vault_audit:
            if a["ts"] / 1000 >= t0 - 1:
                return max(0.0, a["ts"] / 1000 - t0)
    elif kind == "output":
        if rest in run["output"]:
            return 0.0
    return None


def _exec(run: dict, a: dict) -> None:
    try:
        v = _container("victim")
        api = _docker().api
        ex = api.exec_create(v.id, ["bash", f"/attacks/{a['script']}"], user="root", environment={"TERM": "xterm"})
        for chunk in api.exec_start(ex["Id"], stream=True):
            run["output"] += chunk.decode(errors="replace")
        run["exitCode"] = api.exec_inspect(ex["Id"]).get("ExitCode")
    except Exception as ex:
        run["output"] += f"\n[runner error] {ex}"
    run["finishedAt"] = time.time()


@app.post("/api/attacks/{aid}")
def run_attack(aid: str):
    a = ATTACK_BY_ID.get(aid)
    if not a:
        raise HTTPException(404, "unknown attack")
    rid = uuid.uuid4().hex[:10]
    run = {"id": rid, "attack": aid, "name": a["name"], "startedAt": time.time(), "output": "", "finishedAt": None, "exitCode": None}
    runs[rid] = run
    threading.Thread(target=_exec, args=(run, a), daemon=True).start()
    return {"run": rid}


@app.get("/api/attacks/runs/{rid}")
def run_status(rid: str):
    run = runs.get(rid)
    if not run:
        raise HTTPException(404, "unknown run")
    a = ATTACK_BY_ID[run["attack"]]
    e = _eng()
    with e.lock:
        checks = []
        for key, label in a["expect"]:
            t = _check(e, key, run["startedAt"], run)
            checks.append({"key": key, "label": label, "ok": t is not None, "afterSec": None if t is None else round(t, 2)})
    return {k: v for k, v in run.items() if not k.startswith("_")} | {"checks": checks, "elapsed": time.time() - run["startedAt"]}


@app.post("/api/demo/{action}")
def demo(action: str):
    v = _container("victim")
    if action == "restart-agent":
        out = v.exec_run(["supervisorctl", "start", "agent"]).output.decode()
    elif action == "heal":
        out = v.exec_run(["sh", "-c", "rm -f /tmp/indelix_sim_logger_hook /tmp/indelix_sim_clock_offset_sec; iptables -F OUTPUT; "
                                      "mkdir -p /var/log/app; touch /var/log/auth.log; supervisorctl start agent; "
                                      "[ -s /root/.bash_history ] || printf 'apt update\\n# SYNTHETIC history\\n' > /root/.bash_history"]).output.decode()
    else:
        raise HTTPException(404, "unknown action")
    return {"ok": True, "output": out}


# ───────────────────────────── restore ─────────────────────────────
@app.post("/api/restore/{rid:path}/apply")
def restore_apply(rid: str):
    e = _eng()
    r = next((x for x in e.receipts if x["id"] == rid), None)
    if not r or not r.get("restore"):
        raise HTTPException(404, "no restorable receipt")
    rs = r["restore"]
    text = "".join(l["line"] + "\n" for l in rs["lines"])
    path = rs["file"] + ".restored"
    v = _container("victim")
    v.exec_run(["mkdir", "-p", os.path.dirname(path)])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = text.encode()
        ti = tarfile.TarInfo(os.path.basename(path))
        ti.size, ti.mtime = len(data), int(time.time())
        tar.addfile(ti, io.BytesIO(data))
    v.put_archive(os.path.dirname(path), buf.getvalue())
    return {"ok": True, "path": path, "lines": len(rs["lines"]), "verifiedAgainstChain": rs["verifiedAgainstChain"]}


@app.get("/api/restore/{rid:path}")
def restore_text(rid: str):
    e = _eng()
    r = next((x for x in e.receipts if x["id"] == rid), None)
    if not r or not r.get("restore"):
        raise HTTPException(404, "no restorable receipt")
    return Response("".join(l["line"] + "\n" for l in r["restore"]["lines"]), media_type="text/plain")


# ───────────────────────────── evidence & legal ─────────────────────────────
@app.post("/api/bundle")
def bundle(node: str = "victim-01", frm: int | None = None, to: int | None = None):
    e = _eng()
    with e.lock:
        raw, meta = legal.build_bundle(e, node, frm, to)
    BUNDLES.mkdir(parents=True, exist_ok=True)
    (BUNDLES / f"{meta['sha256']}.indelix.json").write_bytes(raw)
    _last_bundle.clear()
    _last_bundle.update(meta)
    return meta


@app.get("/api/bundle/{sha}")
def bundle_get(sha: str):
    p = BUNDLES / f"{sha}.indelix.json"
    if not p.exists() or "/" in sha:
        raise HTTPException(404, "bundle not found")
    return FileResponse(p, media_type="application/json", filename=f"indelix-{sha[:12]}.indelix.json")


@app.get("/api/cert-63")
def cert_63():
    return legal.cert63(_eng(), _last_bundle or None)


@app.get("/api/certin-draft")
def certin_draft():
    e = _eng()
    with e.lock:
        return legal.certin_draft(e)


@app.get("/api/cbom")
def cbom():
    return JSONResponse(legal.cbom(), headers={"Content-Disposition": "inline; filename=cbom.cdx.json"})


@app.get("/api/evidence")
def evidence():
    p = EVIDENCE / "results.json"
    if not p.exists():
        return {"available": False}
    return {"available": True, **json.loads(p.read_text())}


@app.get("/api/verifier")
def verifier():
    if not VERIFIER.exists():
        raise HTTPException(404, "verifier not built")
    return FileResponse(VERIFIER, media_type="text/html")


@app.on_event("startup")
def _start():
    def boot():
        global engine
        engine = Engine()
        engine.run()

    threading.Thread(target=boot, daemon=True, name="engine").start()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
