# README §13 — no-Docker fallback (Linux only; run with `honcho start` from the repo root, venv active).
# DEGRADED by design: no container isolation, so no separate gateway host (two-witness rule off), no snoopy
# command sensor (S2), no iptables attack. Sealing, anchoring, vault, silence, verification and the dashboard work.
# Requires: anvil (Foundry) on PATH, Python deps from requirements.txt, dashboard/dist + verifier/dist built.
chain:     anvil --host 127.0.0.1 --chain-id 31337 --silent
deployer:  env RPC_URL=http://127.0.0.1:8545 SHARED_DIR=run/shared AUDITOR_DIR=run/auditor python -m deployer.main
vault:     env VAULT_DIR=run/vault COLLECTOR_LOG=run/collector/cmd.log PORT=8100 SYSLOG_PORT=5140 python -m vault.server
app:       env APP_LOG=run/victim/log/app/app.log python -m demo.victim.app.server
authgen:   env AUTH_LOG=run/victim/log/auth.log python -m demo.victim.app.authgen
victim:    env NODE_NAME=victim-01 ACCOUNT_INDEX=1 DEPLOYMENT_FILE=run/shared/deployment.json STORE_DIR=run/stores/victim SOURCES=app:run/victim/log/app/app.log,auth:run/victim/log/auth.log WATCH_DIRS=run/victim/log,run/stores/victim VAULT_URL=http://127.0.0.1:8100 REGISTRAR_URL=http://127.0.0.1:7000 python -m agent.indelix_agent
collector: env NODE_NAME=collector-01 ACCOUNT_INDEX=3 DEPLOYMENT_FILE=run/shared/deployment.json STORE_DIR=run/stores/collector SOURCES= CMD_SOURCE=run/collector/cmd.log VAULT_URL=http://127.0.0.1:8100 REGISTRAR_URL=http://127.0.0.1:7000 python -m agent.indelix_agent
watchtower: env DEPLOYMENT_FILE=run/shared/deployment.json VAULT_URL=http://127.0.0.1:8100 python -m watchtower.main
api:       env DEPLOYMENT_FILE=run/shared/deployment.json VAULT_URL=http://127.0.0.1:8100 STORES_ROOT=run/stores BUNDLE_DIR=run/bundles VERIFIER_HTML=verifier/dist/index.html EVIDENCE_DIR=docs/evidence uvicorn api.main:app --host 127.0.0.1 --port 7701
dashboard: npx --prefix dashboard vite preview --port 7700 --strictPort
