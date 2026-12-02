"""Court- and regulator-ready outputs: evidence bundle (.indelix.json, README §12.5), BSA 2023 s.63(4)
certificate data, CERT-In incident draft, and the CycloneDX 1.6 CBOM.

The tool PRE-FILLS. A human party (Part A) and a human expert (Part B) sign.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from typing import Any

from indelix_core import crypto as C
from indelix_core import merkle, pq
from indelix_core import verify as V

# CERT-In Directions 28.04.2022 — Annexure I (types of cyber security incidents to be reported within 6 hours)
CERTIN_TYPES = [
    "Targeted scanning/probing of critical networks/systems",
    "Compromise of critical systems/information",
    "Unauthorised access of IT systems/data",
    "Defacement of website or intrusion into a website and unauthorised changes",
    "Malicious code attacks such as spreading of virus/worm/Trojan/Bots/Spyware/Ransomware/Cryptominers",
    "Attack on servers such as Database, Mail and DNS and network devices such as Routers",
    "Identity Theft, spoofing and phishing attacks",
    "Denial of Service (DoS) and Distributed Denial of Service (DDoS) attacks",
    "Attacks on Critical infrastructure, SCADA and operational technology systems and Wireless networks",
    "Attacks on Application such as E-Governance, E-Commerce etc.",
    "Data Breach",
    "Data Leak",
    "Attacks on Internet of Things (IoT) devices and associated systems, networks, software, servers",
    "Attacks or incident affecting Digital Payment systems",
    "Attacks through Malicious mobile Apps",
    "Fake mobile Apps",
    "Unauthorised access to social media accounts",
    "Attacks or malicious/suspicious activities affecting Cloud computing systems/servers/software/applications",
    "Attacks or malicious/suspicious activities affecting systems/servers/networks/software/applications related to Big Data, Block chain, virtual assets, virtual asset exchanges, custodian wallets, Robotics, 3D and 4D Printing, additive manufacturing, Drones",
    "Attacks or malicious/suspicious activities affecting systems/servers/software/applications related to Artificial Intelligence and Machine Learning",
]


def _proof(records: list[dict], seq: int) -> dict:
    recs = sorted(records, key=lambda r: r["seq"])
    idx, proof = V.proof_for(recs, seq)
    canon_keys = list(C.CANONICAL_KEYS) + ["salt", "leaf"]
    rec = next(r for r in recs if r["seq"] == seq)
    return {"record": {k: rec.get(k) for k in canon_keys}, "proof": proof, "leafIndex": idx, "treeSize": len(recs)}


def _attribute(engine, node: str, epoch: int, ftype: str) -> str | None:
    """§12.5 attributedTo: the receipt observed closest to when this tampering was detected (command receipts first)."""
    t = engine.flag_times.get((node, epoch, ftype)) or engine.flag_times.get((node, epoch, V.TAMPERED)) or engine.flag_times.get((node, epoch, V.RESTORED))
    if t is None:
        return None
    near = [r for r in engine.receipts if r["kind"] != "MAINTENANCE" and t - 15 <= r["seen"] <= t + 2]
    if not near:
        return None
    near.sort(key=lambda r: (not r.get("command"), abs(r["seen"] - t)))
    return near[0]["id"]


def build_bundle(engine, node: str = "victim-01", frm: int | None = None, to: int | None = None) -> tuple[bytes, dict]:
    e = engine
    nid = C.node_id_bytes32(node)
    ns = e.node_state.get(node, {})
    last = ns.get("lastEpoch") or max(e.anchors[node] or [0])
    to = min(to or last, last)
    frm = max(1, frm or max(1, to - 2999))
    anchors = e.anchors[node]
    epochs = [{"epoch": k, "root": a["root"], "count": a["count"], "chainHash": a["chainHash"], "txHash": a["tx"], "block": a["block"],
               "hostTsSec": a["hostTsSec"], "blockTs": a["blockTs"], "status": (e.results[node].get(k).status if e.results[node].get(k) else None),
               "lateStatus": (e.results[node].get(k).late_status if e.results[node].get(k) else None)}
              for k, a in sorted(anchors.items()) if frm <= k <= to]
    lo_ts = epochs[0]["blockTs"] - 5 if epochs else 0
    hi_ts = epochs[-1]["blockTs"] + 5 if epochs else 2**40

    # receipts (all witnesses) in the window, each with an inclusion proof against its own epoch root
    receipts = []
    for r in e.receipts:
        if not (lo_ts <= r["blockTs"] <= hi_ts) or r.get("seq") is None:
            continue
        got = e.vault.epoch(r["witness"], r["epoch"]) if e.vault else None
        if not got:
            continue
        a = e.anchors[r["witness"]].get(r["epoch"], {})
        receipts.append({**_proof(got[1], r["seq"]), "node": r["witness"], "nodeIdBytes32": C.hx(C.node_id_bytes32(r["witness"])),
                         "epoch": r["epoch"], "root": a.get("root"), "chainHash": a.get("chainHash"), "txHash": a.get("tx"),
                         "kind": r["kind"], "mitre": r["mitre"], "title": r["title"], "command": r.get("command"), "user": r.get("user"),
                         "tty": r.get("tty"), "pid": r.get("pid"), "path": r.get("path"), "simulated": r.get("simulated"),
                         "erasedLines": (r.get("restore") or {}).get("erased")})

    # findings: each original line disclosed with its proof (so the restored text is provably authentic)
    findings, disclosed = [], []
    for k in range(frm, to + 1):
        res = e.results[node].get(k)
        if not res or not res.findings:
            continue
        got = e.vault.epoch(node, k) if e.vault else None
        for f in res.findings[:200]:
            item = {"type": f.type, "epoch": k, "seq": f.seq, "detail": f.detail, "original": f.original, "found": f.found,
                    "status": res.status, "attributedTo": _attribute(e, node, k, f.type)}
            if got and f.seq is not None and any(r["seq"] == f.seq for r in got[1]):
                d = {**_proof(got[1], f.seq), "epoch": k, "node": node}
                disclosed.append(d)
                item["disclosedIndex"] = len(disclosed) - 1
            findings.append(item)
    # erased-line restores from receipts
    for r in e.receipts:
        rs = r.get("restore")
        if r["witness"] == node and rs and rs.get("erased"):
            findings.append({"type": "ERASED_FROM_LIVE_LOG", "epoch": r["epoch"], "detail": f"{rs['erased']} sealed line(s) erased from {rs['file']}; restored from vault",
                             "attributedTo": r["id"], "lines": [l["line"] for l in rs["lines"][:50]]})

    silence, cur = [], None
    for ev in e.events:
        if ev.get("node") != node:
            continue
        if ev["event"] == "SilenceBreach":
            cur = {"from": ev["lastSeen"], "detectedAt": ev["detectedAt"], "reporter": ev["reporter"], "tx": ev["tx"]}
        elif ev["event"] == "SilenceEnded":
            silence.append({"from": ev["silentSince"], "to": ev["resumedAt"], **({"detectedAt": cur["detectedAt"], "reporter": cur["reporter"]} if cur else {})})
            cur = None
    if cur:
        silence.append({**cur, "to": None})
    correlations = [{"kind": ev["kind"], "epoch": ev["epoch"], "evidenceHash": ev["evidenceHash"], "tx": ev["tx"], "ts": ev["ts"]}
                    for ev in e.events if ev["event"] == "CorrelationAlert" and ev.get("node") == node]
    clock = [{"epoch": ev["epoch"], "hostTsSec": ev["hostTsSec"], "blockTs": ev["blockTs"], "tx": ev["tx"]}
             for ev in e.events if ev["event"] == "ClockSkew" and ev.get("node") == node]

    pq_seals = []
    try:
        for s in e.vault.pqseals(node):
            if frm <= s["to"] <= to:
                pq_seals.append({"from": s["from"], "to": s["to"], "sig": s["sig"], "pqPubKey": s["pqPubKey"], "chainHashTo": s["chainHashTo"]})
    except Exception:
        pass
    pq_seals = pq_seals[-50:]

    genesis = (e.escrow.records(node)[-1] if e.escrow and e.escrow.records(node) else {})
    bundle = {
        "format": "indelix-bundle-v1",
        "chain": {"chainId": e.dep["chainId"], "rpcHint": e.dep.get("publicRpc", "http://localhost:8545"), "contract": e.dep["contract"],
                  "deployBlock": e.dep.get("deployBlock")},
        "node": {"id": node, "nodeIdBytes32": C.hx(nid), "genesisCommit": ns.get("genesisCommit"), "signer": ns.get("signer"),
                 "pqPubKey": genesis.get("pqPubKey"), "agentHash": ns.get("agentHash"), "role": ns.get("role")},
        "range": {"fromEpoch": frm, "toEpoch": to},
        "epochs": epochs,
        "disclosed": disclosed,
        "receipts": receipts,
        "pqSeals": pq_seals,
        "findings": findings,
        "silence": silence,
        "correlations": correlations,
        "clockSkew": clock,
        "summary": dict(Counter(x["status"] for x in epochs if x["status"])),
        "cbom": "cbom.cdx.json",
        "labels": {"synthetic": "user traffic, auth-style lines", "simulated": "a07 logger hook, a08 clock offset", "real": "app, nginx, snoopy, agents, chain"},
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "generator": "indelix-api 1.0",
    }
    raw = json.dumps(bundle, indent=1, ensure_ascii=False).encode("utf-8")
    meta = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "epochs": len(epochs), "receipts": len(receipts),
            "findings": len(findings), "disclosed": len(disclosed), "pqSeals": len(pq_seals), "node": node, "range": [frm, to]}
    return raw, meta


def cert63(engine, bundle_meta: dict | None, node: str = "victim-01") -> dict:
    ns = engine.node_state.get(node, {})
    return {
        "title": "CERTIFICATE UNDER SECTION 63(4)(c) OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023",
        "note": "Pre-filled by Indelix. A human party signs Part A; a human expert signs Part B. The Supreme Court declined to strike down s.63(4) (Pune Bar Association v. Union of India, order of 22 May 2026) — it is not a final authoritative ruling.",
        "partA": {
            "deponent": {"name": "", "parentName": "", "address": "", "designation": "", "organisation": ""},
            "record": f"Indelix evidence bundle for host {node} (epochs {bundle_meta['range'][0]}–{bundle_meta['range'][1]})" if bundle_meta else "",
            "source": {"type": "Server", "detail": f"{node} — {ns.get('role', '')}; ledger contract {engine.dep['contract']} (chainId {engine.dep['chainId']})"},
            "device": {"makeModel": "", "serial": "", "identifier": f"nodeId {ns.get('nodeId', '')}", "signer": ns.get("signer", "")},
            "lawfulControl": "The device was under the lawful control of the deponent's organisation during the relevant period.",
            "hash": {"algorithm": "SHA-256", "value": bundle_meta["sha256"] if bundle_meta else "", "of": "the .indelix.json bundle file"},
            "place": "", "date": "", "signature": "",
        },
        "partB": {
            "expert": {"name": "", "designation": "", "organisation": "", "address": ""},
            "verification": "Verified with the Indelix court verifier against the public ledger: chain-hash sequence, Merkle inclusion proofs of every disclosed line, receipts and ML-DSA-44 epoch seals.",
            "hash": {"algorithm": "SHA-256", "value": bundle_meta["sha256"] if bundle_meta else ""},
            "place": "", "date": "", "signature": "",
        },
    }


def certin_draft(engine, node: str = "victim-01") -> dict:
    clock = engine.certin()
    incidents = engine.incidents()
    alerts = engine.alerts()
    types = []
    kinds = {k for inc in incidents for k in inc["kinds"]}
    if kinds:
        types += ["Unauthorised access of IT systems/data", "Compromise of critical systems/information"]
    if any(a["event"] == "CorrelationAlert" for a in alerts):
        types.append("Identity Theft, spoofing and phishing attacks")
    ips = Counter()
    for r in engine.receipts:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", (r.get("command") or "") + " " + json.dumps(r.get("restore", {}).get("lines", [])[:50])):
            if not ip.startswith(("10.", "127.", "0.")):
                ips[ip] += 1
    commands = [{"time": r["tsMs"], "user": r.get("user"), "tty": r.get("tty"), "command": r.get("command"), "mitre": r["mitre"], "kind": r["kind"]}
                for r in engine.receipts if r.get("command")][:40]
    return {
        "title": "CERT-In Incident Report — DRAFT (pre-filled by Indelix; review before submission to incident@cert-in.org.in)",
        "reportingDeadline": clock.get("deadline"),
        "timeFirstNoticed": clock.get("noticedAt"),
        "timeSource": clock.get("source"),
        "trigger": clock.get("trigger"),
        "incidentTypes": {"selected": types, "annexureI": CERTIN_TYPES},
        "organisation": {"name": "", "sector": "", "contact": "", "email": "", "phone": ""},
        "systemsAffected": [{"host": node, "role": engine.node_state.get(node, {}).get("role"), "os": "Linux (container)", "ip": "", "location": "India"}],
        "indicators": {"ipAddresses": [ip for ip, _ in ips.most_common(10)], "commands": commands,
                       "mitre": sorted({m for inc in incidents for m in inc["mitre"]}),
                       "silenceWindows": [{"node": a["node"], "ts": a["ts"]} for a in alerts if a["event"] == "SilenceBreach"],
                       "correlationAlerts": [{"kind": a.get("kind"), "ts": a["ts"]} for a in alerts if a["event"] == "CorrelationAlert"]},
        "logsPreserved": "Yes — sealed per second, anchored on a multi-organisation ledger, encrypted copies in an append-only vault (retention 180 days).",
        "actionsTaken": "", "incidentSummary": f"{len(incidents)} attributed tamper incident(s) recorded by Indelix.",
    }


def cbom() -> dict:
    def algo(name, primitive, param, funcs, level, oid=None, notes=""):
        return {"type": "cryptographic-asset", "bom-ref": f"crypto/{name}", "name": name,
                "cryptoProperties": {"assetType": "algorithm", **({"oid": oid} if oid else {}),
                                     "algorithmProperties": {"primitive": primitive, "parameterSetIdentifier": param,
                                                             "executionEnvironment": "software-plain-ram", "implementationPlatform": "x86_64",
                                                             "cryptoFunctions": funcs, "nistQuantumSecurityLevel": level}},
                "description": notes}
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "component": {"type": "application", "name": "Indelix", "version": "1.0.0"}},
        "components": [
            algo("SHA-256", "hash", "256", ["digest"], 2, "2.16.840.1.101.3.4.2.1", "Record leaves, RFC 9162 Merkle tree, genesis commitment, bundle hash (BSA s.63(4))"),
            algo("HMAC-SHA-256", "mac", "256", ["tag", "keyderive"], 2, "1.2.840.113549.2.9", "Forward-secure ratchet K_t, sealing keys S_t, salts, record tags, epoch tags"),
            algo("Keccak-256", "hash", "256", ["digest"], 2, None, "On-chain chain hash (EVM)"),
            algo("ML-DSA-44", "signature", "44", ["sign", "verify"], 2, "2.16.840.1.101.3.4.3.17", "Post-quantum epoch seals every 10 epochs (FIPS 204). Demo: dilithium-py; production: liboqs/HSM"),
            algo("X25519-XSalsa20-Poly1305", "ae", "256", ["encapsulate", "encrypt", "decrypt"], 0, None, "NaCl SealedBox: K0 escrow to the auditor, vault batches. Quantum-vulnerable (X25519) → migrate to ML-KEM-768"),
            algo("XSalsa20-Poly1305", "ae", "256", ["encrypt", "decrypt"], 1, None, "Agent state file at rest (NaCl SecretBox)"),
            algo("ECDSA-secp256k1", "signature", "256", ["sign"], 0, "1.3.132.0.10", "Ledger transaction signatures (EVM). Quantum-vulnerable → ledger-level migration"),
        ],
    }
