# INDELIX — Indelible Logs. Undeniable Evidence.

**The Big Hack 2.0 · Track 02 (Cybersecurity & Blockchain) · Problem B3 — "Logs the attacker can't erase"**

> *You can delete the evidence, but you can't delete the record that you deleted it.*

Indelix turns every server into a witness whose testimony can't be silenced, edited or backdated, even by an attacker with root. It then gives a court proof it can check without trusting anyone.

The full design (threat model, cryptographic spec, business case, pitch, Q&A) is in `INDELIX_README.md`. This file covers running and verifying the build. **`CODE_GUIDE.md` explains every file and every command** (including exactly what `reset` does).

---

## Quick start (Windows)

```powershell
.\indelix.ps1 demo      # starts everything and opens http://localhost:7700
```

Requirements: Docker Desktop. Node.js 18+ is needed only if you rebuild the UI with `.\indelix.ps1 ui`; the built UI ships in `dashboard/dist` and `verifier/dist`. Linux/macOS: `make demo`.

| What | Where |
|---|---|
| Dashboard (SOC + Attack Lab + court tools) | http://localhost:7700 |
| SOC API | http://localhost:7701/api/state |
| Ledger JSON-RPC (Anvil, chainId 31337) | http://localhost:8545 |
| Public gateway (victim app behind nginx) | http://localhost:8180 |
| Vault (append-only) | http://localhost:8100/v1/info |
| **Court verifier (one offline HTML file)** | `verifier/dist/index.html` · also served at http://localhost:7702 |

| Command | Does |
|---|---|
| `.\indelix.ps1 reset` | Deletes **all** state (chain, keys, vault, logs, bundles), starts fresh and waits for 12 s of sealed history. Takes about 20 s. |
| `.\indelix.ps1 shell` | Root shell on the victim. Every command you type is already on another machine. |
| `.\indelix.ps1 attack a03` | Runs one of the 11 attacks from the terminal. |
| `.\indelix.ps1 heal` | Restarts the agent, flushes the firewall and removes demo hooks. |
| `.\indelix.ps1 bundle` | Exports a court evidence bundle to `.\evidence\`. |
| `.\indelix.ps1 test` | Runs forge, pytest, the browser test vectors, and the Phase 2/3/4 acceptance suites against the live stack. |
| `.\indelix.ps1 bench` | Re-measures E1–E10 into `docs/evidence/results.md`. |

---

## Architecture

```
 Internet ─▶ gateway-01 (nginx + agent) ─X-Request-ID─▶ victim-01 (Flask app, SYNTHETIC auth, snoopy, rsyslog, agent)
                    │                                        │  snoopy execve lines ──TCP──▶ vault:5140 → collector-01 agent
                    │ roots / s                              │ roots / s + sealed batches
                    ▼                                        ▼
            IndelixLedger.sol (Anvil) ◀──────────── vault + collector-01 (append-only, no DELETE, separate trust domain)
                    │  events            ▲ flagSilence / flagCorrelation
                    ▼                    │
              SOC API + dashboard    watchtower (permissionless silence + two-witness rule)
                    │ .indelix.json
                    ▼
              court verifier (static HTML, talks only to the ledger)
```

| Path | Contents |
|---|---|
| `contracts/` | `IndelixLedger.sol` (append-only epochs, receipts in the same tx, permissionless silence, consensus time) and 20 forge tests |
| `indelix_core/` | Forward-secure ratchet, record sealing, RFC 9162 Merkle, chain hash, receipt classifier, ML-DSA-44, the **single verification module**, evidence loaders |
| `agent/` | Inode-aware tailer with file-effect detection, S1 inotify sensor, 1 s epochs with priority close, single-submitter FIFO, encrypted state, offline buffer |
| `vault/` | Append-only evidence store (409 on overwrite, 405 on delete, both audited), escrow, syslog receiver |
| `watchtower/` | Silence flagging, `ADMIN_LOGIN_CORROBORATION` (GHOST_SESSION) |
| `api/` | State engine (continuous re-verification, receipts → attributed incidents with vault restore), attack runner, bundle, BSA s.63(4), CERT-In draft, CBOM |
| `dashboard/` | React UI — Live monitor, Attack lab, Incidents, Blockchain, Court evidence (one-click evidence report); guided demo |
| `verifier/` | Zero-backend court verifier, built into one self-contained HTML file |
| `demo/` | Victim and gateway images, SYNTHETIC traffic, attacks `a01`–`a11` and `run_all.sh` |
| `baseline/`, `bench/` | Baselines (`naive_anchor.py` B1, `local_fss.py` B2, `db_instead_of_chain.py` B3) and the E1–E10 harness |
| `scripts/` | Phase 0 smoke tests, Phase 2/3/4 acceptance suites, test-vector generator |
| `docs/` | Smoke results, PQ interop, `test-vectors.json`, certificate template, `cbom.cdx.json`, `evidence/results.md` |
| `Procfile` | §13 no-Docker fallback (Linux, degraded) |

**Data labelling (track rule):** user traffic and auth lines are **SYNTHETIC**. The a07 logger hook and the a08 clock offset are **SIMULATED** and only exist when `DEMO_MODE=1`. Everything else is real: the app, nginx, snoopy command lines, agents, chain transactions and all measurements. Signing keys come from Anvil's public test mnemonic and are for the demo only.

---

## Phase-by-phase verification (all run on this machine)

| Phase | Acceptance | Result |
|---|---|---|
| 0 | PQ interop · snoopy→collector · iptables · Anvil round-trip | 4/4. Collector receives a command **2 ms** after execve. Anchor round-trip median **30 ms**. 0 s block-time drift. |
| 1 | `forge test`, `pytest` | **20/20** forge, **72/72** pytest on Windows and Linux (incl. the RFC 6962 reference root and the §10.8 late rules) |
| 2 | 60 VALID epochs per node, 0 ClockSkew; `rm` → receipts from 2 witnesses ≤ 2 s; store wipe survived; RPC down 10 s → in-order flush | **12/12** (receipts in 116–171 ms) |
| 3 | `pkill` → receipt **before** SilenceBreach ≤ 7 s; A7 → GHOST_SESSION | **6/6** |
| 4 | All 11 attacks visible within 5 s | **32/32** expectations |
| 5 | Dashboard: all pages live, no console errors, attack runnable from the UI | 5 pages, 0 errors, A01 caught in about 0.5 s from a click |
| 6 | Verifier works with the API and dashboard **stopped**; prints s.63(4) certificate and CERT-In draft | Genuine bundle **VERIFIED 14/14**. One edited line → **FAILED**. 98/98 browser test vectors. |
| 7 | E1–E10 measured | `docs/evidence/results.md` |

### Headline numbers (measured, see `docs/evidence/results.md`)
- **E1** (11 attacks × 30 trials × 5 systems, in about 15 s): Indelix detects, locates and recovers **100%** of attacks. The naive 5-minute anchor detects 50–100% of content attacks and never locates, attributes or recovers. **B3 (the blockchain replaced by a company DB) fails the insider attack in 100% of trials.**
- **E2**: **0 false positives** over 1,000,000 lines, 10 logrotates, 5 agent restarts and 3 ledger outages.
- **E3/E4**: attacks become visible at the off-host SOC in about **0.4–0.6 s**. Receipt latency median is about 0.34 s.
- **E7**: proof size is 640 B for 1,000,000 lines. **E8**: ML-DSA-44 verifies in about 1.2 ms in the browser.
- **E9**: all four "remove the blockchain" guarantees fail with a company DB and hold with the ledger.

### Honest limitations
- The command sensor (snoopy) hooks `execve` in user space. It sees everything run from a shell, but not the first process that `docker exec` starts directly (runc is static), and root can bypass it. Production uses auditd with `-e 2` or eBPF.
- Attribution covers commands that the classifier recognises. A Python forging script (A6/A9) or an insider (A10) is **detected, located and recovered, but not attributed to a person**.
- An epoch anchored late after an outage also raises the contract's ClockSkew event (the contract can't tell "late" from "skewed"). Auditor mode separates the two (VALID-LATE).
- The demo ledger is a single Anvil node. Python key erasure is best-effort. dilithium-py is not constant-time. The certificate needs human signatures. See §17 of the design document.
