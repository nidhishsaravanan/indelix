# Indelix — Code Guide

This guide explains **every file in the project**: what it is, what happens inside it, and what you do with it (or what happens when you run or change it). The design itself — why each piece exists — is in `INDELIX_README.md`; section numbers like §10.3 refer to that document.

---

## 1. The control script: what each command really does

Everything is run from PowerShell in the project folder: `.\indelix.ps1 <command>`.

| Command | What actually happens, step by step | When to use it |
|---|---|---|
| `demo` | 1) Starts Docker Desktop if it isn't running. 2) Builds the dashboard and verifier web pages if `dist/` is missing. 3) `docker compose up -d --build` starts all 10 containers. 4) Waits until all three witnesses are anchoring. 5) Opens http://localhost:7700. **Existing data — including the blockchain — is kept.** | First start of the day, or after a reboot (your history is still there). |
| `reset` | 1) **Kills all containers** (no graceful shutdown — the data is about to be deleted). 2) `docker compose down -v` **deletes every Docker volume**: the blockchain, the deployed contract, all keys, the vault, every log file, every local store, every exported bundle. 3) Starts everything again from zero: a new chain, the contract is deployed again, every agent creates a **new genesis key** and escrows it to the auditor. 4) Waits until each witness has **12 seconds of sealed history**, so the dashboard is never empty. Takes about 20 seconds. | Right before showing the demo, so the incident list starts empty. Any time things look confused. |
| `status` | Shows each container's state and, from the SOC API, each witness's latest second and whether it is silent. Changes nothing. | Quick health check. |
| `attack a03` | Runs `demo/attacks/a03_*.sh` **as root inside the victim container** — exactly like typing it there. | Attacking from the terminal instead of the Attack lab page. |
| `shell` | Opens an interactive **root** shell in the victim. Every command you type is already on another machine (the collector). | Letting a judge be the attacker. |
| `heal` | Undoes demo side effects: restarts a killed agent, removes the firewall rule, removes the a07/a08 simulation files, recreates the history file. Evidence is **not** removed. | After a04/a05 (agent dead / network blocked). Same as the "Reset victim" button. |
| `bundle` | Asks the SOC API to build an evidence bundle and saves it to `.\evidence\indelix-<hash>.indelix.json`. | Getting a file for the court verifier. |
| `verifier` | Opens `verifier/dist/index.html` in your browser — straight from disk, no server. | Showing that verification needs nothing from us. |
| `test` | Runs every test: 20 contract tests, 69 Python tests, 98 browser test vectors, and the Phase 2/3/4 acceptance suites against the live stack (these run real attacks). About 5 minutes. | After any code change. |
| `bench` | Measures experiments E1–E10 and writes `docs/evidence/results.md` + `results.json` (for your slides). About 5 minutes. | Refreshing the numbers. |
| `ui` | Rebuilds the dashboard and verifier web pages (`npm` + Vite). | After editing anything under `dashboard/src` or `verifier/src`. |
| `stop` | Stops the containers; **keeps all data**. `demo` resumes. | End of the day. |
| `logs [service]` | Follows the logs (e.g. `logs victim`). | Debugging. |

**Where things run:** dashboard http://localhost:7700 · SOC API http://localhost:7701 · court verifier http://localhost:7702 (or the file) · ledger RPC http://localhost:8545 · vault http://localhost:8100 · victim website through the gateway http://localhost:8180.

---

## 2. What happens when you…

**…open the dashboard.** The page (`dashboard/src/lib/api.jsx`) asks `GET /api/state` once per second. The SOC API answers from its in-memory engine (`api/engine.py`), which every 0.3 s reads new ledger events, re-verifies new seconds, and turns receipts into incidents.

**…click "Run as root" on A01 in the Attack lab.** `POST /api/attacks/a01` → `api/main.py` runs `docker exec -u root victim bash /attacks/a01_edit.sh`. Inside the victim:
1. bash executes `sed -i …`. **snoopy** (`demo/victim/snoopy.ini`) logs the command *before it runs*; rsyslog (`demo/victim/rsyslog.conf`) forwards it to `collector:5140` within ~2 ms.
2. The vault's syslog receiver (`vault/server.py`) writes it to `/collector/cmd.log`; the **collector agent** seals it, classifies it as `LOG_EDIT` (`indelix_core/receipts.py`) and anchors it immediately (priority close) with a `TamperReceipt` event.
3. On the victim, the agent's **tailer** (`agent/tailer.py`) notices `app.log` was replaced by an edited copy and emits its own `LOG_EDIT` receipt.
4. The SOC engine sees both receipts, compares the sealed lines (from the vault) with what is left in `app.log`, and finds exactly which lines were erased → "N erased lines restored from vault".
5. The page polls `GET /api/attacks/runs/<id>`; each expected reaction ticks green with the time it took.

**…click a square in the Evidence timeline.** `GET /api/epoch/<node>/<second>` returns that second's on-chain anchor and sealed lines with Merkle proofs. `dashboard/src/components/EpochDrawer.jsx` then **re-checks every proof in your browser** (`dashboard/src/lib/crypto.js`, WebCrypto) against the on-chain root — the server isn't trusted for that.

**…click "Generate bundle" (Court evidence).** `POST /api/bundle` → `api/legal.py` collects every anchored second, receipt, finding (with the original line and its proof), PQ seal and silence window into a `.indelix.json`, and returns its SHA-256 — the hash printed on the s.63(4) certificate.

**…open the court verifier and press Verify.** `verifier/src/verify.js` connects **only to the ledger RPC**, recomputes every chain hash, checks every Merkle proof and receipt event, verifies the ML-DSA-44 seals, then prints the s.63(4) certificate and the CERT-In draft. It works with the API and dashboard switched off.

**…press "Guided demo".** `dashboard/src/components/GuidedDemo.jsx` walks through the README §15.2 script: it shows the line to say, switches page, and its "Run attack" button calls the same attack endpoint.

---

## 3. File by file

### Root

| File | What it is / what happens | What you do with it |
|---|---|---|
| `INDELIX_README.md` | The full design and business document (the specification). | Read it; it's the source of truth. |
| `README.md` | Short project overview: quick start, architecture, test results. | Read first. |
| `CODE_GUIDE.md` | This file. | — |
| `indelix.ps1` | The Windows control script (section 1). | Run it. |
| `Makefile` | The same commands for Linux/macOS (`make demo`, `make reset`, …). | Use on Linux/macOS. |
| `Procfile` | §13 no-Docker fallback for Linux (`honcho start`). Degraded on purpose: no separate gateway, no snoopy. | Only if Docker is unavailable. |
| `docker-compose.yml` | Defines the 10 services, their trust domains, ports and volumes (which data survives a restart). Comments explain each. | Change ports or add services here. |
| `requirements.txt` | Python packages for every container. | Add a dependency here, then rebuild. |
| `.env.example` | All tunable settings with explanations (DEMO_MODE, MAX_SILENCE, …). | Reference. |
| `.gitignore` | Files git ignores (venv, node_modules, build caches). | — |

### `contracts/` — the blockchain part (Solidity, Foundry)

| File | What happens inside | What you do |
|---|---|---|
| `src/IndelixLedger.sol` | The ledger rules (§11). `anchorWithReceipts` accepts a second only if it is the **next** number and extends the **previous chain hash** — so no gaps, forks or rewrites — and emits `TamperReceipt` events in the same transaction. `flagSilence` can be called by **anyone** once a node has been quiet for 5 s. Compares host time with block time and emits `ClockSkew`. `registerNode` / `resetNode` (admin), `flagCorrelation` (watchtower), `attest` (auditor), `submitPqSeal`. | If you change it: `forge build`, then re-export the ABI to `indelix_core/abi/IndelixLedger.json`. |
| `test/IndelixLedger.t.sol` | 20 tests: every acceptance test from §11 plus extra coverage (rewrite refused, reset keeps history…). | `.\indelix.ps1 test` runs them. |
| `foundry.toml` | Compiler settings (Solidity 0.8.24, optimizer, `via_ir` — needed because `anchorWithReceipts` has 8 parameters). | — |

### `indelix_core/` — the shared library (used by agent, API, watchtower, tests)

| File | What happens inside | Notes |
|---|---|---|
| `crypto.py` | §10 exactly: genesis key K₀ and its commitment; the **ratchet** `K_{t+1} = HMAC(K_t, "ratchet"‖t)`; the per-second **sealing key** `S_t = HMAC(K_t, "seal"‖t)`; canonical JSON of a record; salt → leaf → tag; epoch tag; the **chain hash** (identical to the contract's keccak). | Never change formulas without regenerating `docs/test-vectors.json`. |
| `merkle.py` | RFC 9162 Merkle tree: root of a second's leaves, inclusion proofs, proof verification. | |
| `receipts.py` | The §7.3 table: regex rules mapping a command (`sed -i … /var/log`, `pkill … indelix`, `date -s`, …) to a receipt kind + MITRE ID; parses snoopy lines into user/pid/tty/command. | Add a new anti-forensic pattern here (and a test in `tests/test_core.py`). |
| `verify.py` | **The single verification logic** (§10.8). For one second: VALID / RESTORED (deleted on host, vault copy matches) / TAMPERED (exact line diff) / DELETED_UNRECOVERABLE; forward-integrity violations; LATE rules (VALID_LATE, FORGED_LATE, LATE_POST_SILENCE_UNVERIFIABLE). | Everything else calls this. |
| `evidence.py` | Readers for: a node's local store (`epoch-<t>.jsonl`, `epochs.jsonl`), the vault in auditor mode (decrypts batches), the escrowed K₀ (derives any second's key), cached on-chain data. | |
| `chain.py` | Ledger client and the **single-submitter queue**: one thread per account sends transactions strictly in order, re-sending the same signed transaction if the network drops — no nonce errors. Demo accounts come from Anvil's public test mnemonic. | |
| `pq.py` | Post-quantum seals: ML-DSA-44 sign/verify of "seconds a–b end with chain hash X". | |
| `abi/IndelixLedger.json` | Compiled contract (ABI + bytecode) used to deploy and call it. | Regenerate after contract changes. |

### `agent/` — runs on every protected machine (victim, gateway, collector)

| File | What happens inside | What happens when… |
|---|---|---|
| `indelix_agent.py` | Startup: load encrypted state or create a **genesis** (new K₀ → escrow to the auditor via the vault → register on-chain → wipe K₀). Then forever: collect lines → every second (or **immediately** on an anti-forensic receipt) seal them with `S_t`, build the Merkle root, write `epoch-<t>.jsonl` + a header line in `epochs.jsonl`, send an encrypted copy to the vault, queue one anchor transaction, **ratchet and destroy the old key**, save state. Every 10 seconds: ML-DSA seal. Measures clock offset vs NIC/NPL NTP (vault clock when offline). | …it's killed: it stays dead (a04) until `heal`. …its store is deleted: it recreates it and keeps going. …the network is cut: it keeps sealing and anchors the backlog in order later (LATE). |
| `tailer.py` | Reads new lines of a log file; remembers the file's inode, position and a hash of the last 4 KB. Detects **deleted**, **truncated**, **replaced (sed -i)**, **modified in place** and **rotated** files and emits receipts with the range of sealed lines affected. | |
| `s1_sensor.py` | inotify watcher for things that aren't tailed: the agent's own store, `/etc/ld.so.preload` (snoopy), shell history. Groups bursts (e.g. `rm -rf`) into one receipt per folder. | |

### `vault/server.py` — off-host evidence store + command receiver

An **append-only** HTTP API (§12.4): `POST /v1/batches/<node>/<second>` stores an encrypted batch; re-posting different content → **409**; any DELETE/PUT/PATCH → **405**; both are written to an audit log. Reading needs the auditor token. Also stores K₀ escrows and PQ seals, serves `/v1/time` (the clock reference), and runs the **syslog receiver on :5140** that writes snoopy command lines to `/collector/cmd.log` for the collector agent.

### `watchtower/main.py` — independent watcher

Every 0.2 s: (1) for each node, if 5 s passed without an anchor, calls `flagSilence` on-chain; (2) **two-witness rule**: for every gateway `POST /admin/login → 200`, the victim's app log must contain `ADMIN_LOGIN_SUCCESS` with the same request id within 3 s, otherwise `flagCorrelation(... "GHOST_SESSION")`. Status at `:7100/status`.

Two safety rules prevent false accusations:
- **Only accuse a host that was witnessing.** If the victim wasn't sealing at that moment (agent killed, store wiped), the login is classified `VICTIM_BLIND`, not a ghost. That blind period is already on-chain as a `SilenceBreach`. If the agent restarts and seals the backlog, the login is simply `CORROBORATED`.
- **Never accuse twice.** On startup the watchtower reads the ghost alerts already on-chain and won't re-flag the same evidence after a restart.

### `deployer/main.py` — one-time setup + registrar

Deploys the contract, grants the watchtower and auditor roles, creates the **auditor's key pair** (public half for everyone, secret half on a volume only auditor-side services can see), then answers `POST /register` so new agents get registered (or publicly reset) on-chain.

### `api/` — the SOC (Security Operations Centre) backend

| File | What happens inside |
|---|---|
| `main.py` | All HTTP endpoints (also reachable without the `/api` prefix, as §14 names them): `/state` for the dashboard, `/incidents`, `/receipts`, `/findings`, `/alerts`, `/timeline`, `/epoch/<node>/<n>`, `/ledger` (the Blockchain page), the **attack runner** (`POST /attacks/aNN` = `docker exec` into the victim, with a checklist of expected detections), `/demo/heal`, restore-to-host, `/bundle`, `/cert-63`, `/certin-draft`, `/cbom`, `/evidence`, `/verifier`. |
| `engine.py` | The brain: follows ledger events; verifies every new second and **re-verifies any second whose stored copy changes** (tampering is noticed even without a receipt); turns receipts into **incidents** (one per attacker action; ghost sessions included) and works out which erased lines to restore; computes the CERT-In clock from on-chain time. |
| `legal.py` | Builds the `.indelix.json` bundle (§12.5, with `attributedTo` on findings), the BSA s.63(4) certificate data, the CERT-In draft (Annexure I types, indicators) and the CycloneDX CBOM. |

### `dashboard/` — the web interface (React + Vite)

| File | What it shows / does |
|---|---|
| `src/App.jsx` | Layout: left navigation (5 pages: Live monitor, Attack lab, Incidents, Blockchain, Court evidence), guided-demo button, verification drawer, notification toast. |
| `src/pages/Live.jsx` | **Live monitor**: one-line status (protected / N incidents), the three witnesses, the evidence timeline, recent incidents, CERT-In clock when running. |
| `src/pages/AttackLab.jsx` | Pick an attack, run it as root, see the attacker's terminal and what Indelix recorded (with timings). "Reset victim" = heal. |
| `src/pages/Incidents.jsx` | Every incident: who, command, all receipts, restored lines (view / download / write back); ledger findings grouped by range; other on-chain alerts. |
| `src/pages/Blockchain.jsx` | **Blockchain** page: network and contract, the off-host vault (180-day retention, no delete), the live **hash chain** (each second links to the previous; click to verify) and recent blocks. Data: `GET /api/ledger`. |
| `src/pages/Court.jsx` | **One-click evidence report** (summary, incident timeline with who/command, restored lines, blockchain proof, s.63(4) certificate, CERT-In draft — printable) → open verifier → the s.63(4) certificate and CERT-In report on their own. |
| `src/components/Timeline.jsx` | The squares: one per sealed second per witness; colour = verification status; gaps = recorded silence. |
| `src/components/EpochDrawer.jsx` | Side panel for one second; verifies every line's proof in the browser. |
| `src/components/IncidentCard.jsx`, `ReceiptCard.jsx` | How an incident / a single receipt is displayed. |
| `src/components/GuidedDemo.jsx` | The 10-step §15.2 demo script. |
| `src/components/CertinClock.jsx` | The 6-hour CERT-In countdown (starts at the first on-chain evidence). |
| `src/components/ui.jsx` | Small building blocks (panel, page header, hash, chip). |
| `src/lib/api.jsx` | Talks to the API; 1-second live polling; one toast per new receipt. |
| `src/lib/crypto.js` | Browser re-implementation of leaf hashing + RFC 9162 proof check. |
| `src/lib/format.js` | Time, number and hash formatting. |
| `src/styles/base.css` | The whole visual design. |
| `index.html`, `vite.config.js`, `package.json`, `public/favicon.svg` | Build setup. `dist/` is the built site served by nginx. |

After editing: `.\indelix.ps1 ui` (the running nginx serves the new files immediately).

### `verifier/` — the zero-backend court verifier

| File | What happens inside |
|---|---|
| `src/core.js` | Independent JavaScript re-implementation of canonical JSON, leaves, RFC 9162, chain hash, ML-DSA verification. |
| `src/verify.js` | The verification steps against the ledger (14 checks) and on-chain timestamps for the CERT-In draft. |
| `src/main.js`, `src/style.css`, `index.html` | The page: load bundle, enter RPC, verify, print s.63(4) certificate and CERT-In draft. |
| `test/vectors.test.mjs` | Checks `core.js` reproduces all 98 Python test vectors byte for byte. |
| `test/pq-bench.mjs` | E8: ML-DSA speed in JavaScript. |
| `vite.config.js` | Builds **one self-contained HTML file**: `dist/index.html`. |

### `demo/` — the demo world

| File | What it is |
|---|---|
| `victim/Dockerfile`, `entrypoint.sh`, `supervisord.conf` | The victim machine: Python, snoopy, rsyslog, iptables; supervisord runs rsyslog, the app, the auth generator and the agent (**not restarted automatically** when killed — that's the a04 point). |
| `victim/snoopy.ini` | snoopy's log format (uid, sid, ppid, tty, cwd, binary, command). |
| `victim/rsyslog.conf` | Forwards every snoopy line to `collector:5140` over TCP; keeps a local copy in `/var/log/commands.log`. |
| `victim/app/server.py` | The demo web app (`/`, `/login`, `/admin/login`, `/admin/export`); logs each event with the gateway's request id; contains the **SIMULATED** a07 logger hook (only with `DEMO_MODE=1`). |
| `victim/app/authgen.py` | Writes **SYNTHETIC** sshd/sudo lines to `/var/log/auth.log`. |
| `gateway/` | nginx reverse proxy that creates and logs a request id for every request (the second witness), plus its own agent. |
| `traffic.py` | **SYNTHETIC** users: page views, logins, legitimate admin logins, and a recurring "attacker" from 203.0.113.9. |
| `attacks/a01…a11*.sh` (+ `a06_forge.py`, `a09_regenerate.py`, `a10_insider.py`, `_common.py`) | The 11 attacks of §15.1, as real root commands. |
| `attacks/run_all.sh` | §15.1: all 11 attacks in a row, 15 s apart, healing in between. `docker compose exec -u root victim bash /attacks/run_all.sh`. |

### `docker/`

| File | What it is |
|---|---|
| `python.Dockerfile` | Image for deployer, vault(+collector), watchtower, API, traffic, tools. |
| `supervisord-vault.conf` | Runs the vault server and the collector agent together. |
| `indelix-agent` | Launcher so the process is named `indelix-agent` (what `pkill -f indelix-agent` matches). |
| `dashboard-nginx.conf` | Serves the dashboard and forwards `/api/` to the SOC API. |

### `baseline/` and `bench/` — the evidence (§16)

| File | What it is |
|---|---|
| `baseline/world.py` | A simulated server + attacker + ground truth used for fast trials. |
| `baseline/plain_logs.py` | B0 — no protection. |
| `baseline/naive_anchor.py` | B1 — hash the log file to a blockchain every 5 minutes. |
| `baseline/local_fss.py` | B2 — local forward-secure sealing only (journald-FSS style). |
| `baseline/db_instead_of_chain.py` | B3 — Indelix with the blockchain replaced by a company database (the "remove the blockchain" test). |
| `baseline/indelix_sim.py` | In-process Indelix using the real `indelix_core` crypto and verifier. |
| `bench/attacks.py` | The 11 attacks applied to every system in the simulation. |
| `bench/e1_harness.py` | E1: 11 attacks × 30 trials × 5 systems (~15 s). `python bench/e1_harness.py 30`. |
| `bench/run_all.py` | All experiments E1–E10 → `docs/evidence/results.json` / `.md`. |

### `scripts/` and `tests/`

| File | What it is |
|---|---|
| `scripts/smoke/*` | Phase 0 de-risking tests (PQ interop, Anvil round-trip, snoopy/iptables compose). Results in `docs/phase0-smoke.md`. |
| `scripts/phase2_check.py`, `phase3_check.py`, `phase4_check.py` | Acceptance suites against the live stack (run by `.\indelix.ps1 test`). |
| `scripts/gen_test_vectors.py` | Regenerates `docs/test-vectors.json` from the Python code. |
| `tests/test_core.py` | Crypto, Merkle (incl. RFC 6962 reference), receipt regex table, PQ. |
| `tests/test_tailer.py` | File-effect detection (truncate, sed -i, delete, rotation…). |
| `tests/test_verify.py` | Verification statuses incl. the §10.8 late-epoch rules. |

### `docs/`

| File | What it is |
|---|---|
| `phase0-smoke.md`, `pq-interop.md` | Phase 0 results. |
| `test-vectors.json` | Values both implementations must reproduce. |
| `certificate-template.md` | The s.63(4) certificate with auto-filled vs human fields marked. |
| `cbom.cdx.json` | Cryptography Bill of Materials (CycloneDX 1.6). |
| `evidence/results.md`, `results.json` | Measured E1–E10 results. |

---

## 4. Where the data lives (Docker volumes)

| Volume | Contents | Deleted by `reset`? |
|---|---|---|
| `shared` | `deployment.json` (contract address, auditor public key) | yes |
| `auditor` | auditor secret key — mounted only in API, watchtower, deployer | yes |
| `vault-data` | encrypted batches, escrows, PQ seals, audit log | yes |
| `victim-store`, `gateway-store`, `collector-store` | each agent's local `epoch-<t>.jsonl`, `epochs.jsonl`, encrypted state | yes |
| `victim-logs`, `gateway-logs`, `collector-log` | the raw log files | yes |
| `bundles` | exported evidence bundles | yes |
| `chain-data` | the blockchain (`ledger.json`): every block, anchor and event — saved every 2 s and on shutdown | yes |

The blockchain is **persistent**: stopping Docker or restarting the laptop keeps the full ledger, and the agents resume with the same keys. The time the system was down is recorded on-chain as a silence window. Only `reset` starts a new chain.
