# INDELIX — Linux/macOS equivalents of indelix.ps1
.PHONY: demo reset status attack shell bundle test bench ui ui-if-missing stop
API := http://localhost:7701

demo: ui-if-missing
	docker compose up -d --build
	@echo "Dashboard http://localhost:7700 · API $(API) · RPC http://localhost:8545"

reset:
	docker compose down -v -t 1
	docker compose up -d

status:
	docker compose ps

attack:  ## make attack A=a01
	docker compose exec -T -u root victim bash -c 'bash /attacks/$(A)_*.sh'

shell:
	docker compose exec -u root victim bash

bundle:
	curl -s -X POST "$(API)/api/bundle?node=victim-01"

test:
	docker run --rm -v "$(PWD)/contracts:/work" -w /work ghcr.io/foundry-rs/foundry:stable "forge test"
	docker compose run --rm tools python -m pytest -q tests
	cd verifier && node test/vectors.test.mjs
	docker compose run --rm tools python -m scripts.phase2_check
	docker compose run --rm tools python -m scripts.phase3_check
	docker compose run --rm tools python -m scripts.phase4_check

bench:
	cd verifier && node test/pq-bench.mjs
	docker compose run --rm -e EVIDENCE_DIR=/opt/indelix/docs/evidence tools python -m bench.run_all

ui:
	cd dashboard && npm install && npx vite build
	cd verifier && npm install && npx vite build

ui-if-missing:
	@test -f dashboard/dist/index.html || $(MAKE) ui

stop:
	docker compose stop
