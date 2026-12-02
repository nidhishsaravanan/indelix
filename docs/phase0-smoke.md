# Phase 0 — smoke tests (de-risking the demo)

Run on: Windows 11 + Docker Desktop 29.7.2 (WSL2 backend), Foundry 1.5.1, Python 3.11, Node 24.
Date: 2026-11-20.

| # | Test | Command | Result |
|---|------|---------|--------|
| 1 | **PQ interop**: sign with dilithium-py `ML_DSA_44`, verify with `@noble/post-quantum` 0.4.1 `ml_dsa44` in Node | `python scripts/smoke/pq_sign.py > pq.json && node scripts/smoke/pq_verify.mjs pq.json` | **PASS**: valid signature verifies; 1-bit message change rejected. Details: `docs/pq-interop.md` |
| 2 | **snoopy → rsyslog → collector:5140**: `ls` inside the victim appears on the collector | `docker compose exec victim ls /etc/hostname-latency-probe` | **PASS**: line received **2 ms** after exec (ms timestamps taken inside the containers). `imklog` is not loaded; `/dev/log` present; `/etc/ld.so.preload` → `libsnoopy.so` |
| 3 | **iptables** in the victim (`cap_add: [NET_ADMIN]`, `iptables-legacy`) | `iptables -A OUTPUT -p tcp --dport 8545 -j DROP` / `-D` | **PASS**: rule added, listed and removed. No fallback needed |
| 4 | **Anvil auto-mine round-trip** from Python | `python scripts/smoke/anvil_roundtrip.py` | **PASS**: 90 `anchorWithReceipts` txs (3 nodes × 30 epochs): median **30.4 ms**, p95 41.0 ms, max 59.9 ms (target < 200 ms). Block timestamp drift vs wall clock **0 s**, **0** `ClockSkew` events, Python chain-hash == on-chain chain-hash |

## Observations that shaped the build
* `forge build` needs `via_ir = true` (8-argument `anchorWithReceipts` hits stack-too-deep). Under via-IR,
  tests must read time with `vm.getBlockTimestamp()` (the optimizer caches `block.timestamp` across `vm.warp`).
* Anvil auto-mining keeps `block.timestamp` aligned with wall-clock time even at ~31 tx/s, so the
  fallback `--block-time 1` is not needed.
* snoopy message format is set explicitly in `/etc/snoopy.ini` (adds `ppid`), rsyslog forwards with an
  explicit template (`<host> <tag>: <msg>`), and the collector stamps the receive time in ms.
