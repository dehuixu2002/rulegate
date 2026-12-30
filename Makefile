PYTHON ?= .venv/bin/python
.PHONY: setup test demo up smoke reload gate-boundary gate gate-load acceptance down
acceptance: test
	$(PYTHON) scripts/acceptance.py
setup:
	python3 -m venv .venv
	$(PYTHON) -m pip install -r requirements-dev.txt
test:
	docker compose config --quiet
	$(PYTHON) -m unittest discover -v -s tests
demo:
	$(PYTHON) scripts/demo.py
up:
	docker compose up --build --wait --wait-timeout 120
smoke:
	python3 scripts/smoke.py
reload:
	docker compose exec -T canary wget -qO- --post-data='' http://127.0.0.1:9090/_/reload
gate-boundary:
	python3 scripts/gate_cli.py run --corpus corpora/boundary.json --docker-stats
gate:
	python3 scripts/gate_cli.py run --corpus corpora/synthetic_v1.json --docker-stats
gate-load:
	python3 scripts/gate_cli.py run --corpus corpora/boundary.json --docker-stats --repeat 25 --concurrency 1
	python3 scripts/gate_cli.py run --corpus corpora/boundary.json --docker-stats --repeat 25 --concurrency 8
down:
	docker compose down

.PHONY: verify-patch crash-drill benchmark package release
verify-patch:
	$(PYTHON) scripts/gate_cli.py verify-patch
crash-drill:
	$(PYTHON) scripts/acceptance.py --crash-drill
benchmark:
	test -n "$(BASELINE_DIR)"
	$(PYTHON) scripts/benchmark.py --baseline-dir "$(BASELINE_DIR)"
package:
	$(PYTHON) scripts/package.py
release:
	$(PYTHON) scripts/acceptance.py --release

.PHONY: recovery-drill storage-lab idle-drill quota-drill
quota-drill:
	$(PYTHON) scripts/benchmark.py --mode quota

idle-drill:
	$(PYTHON) scripts/benchmark.py --mode idle

recovery-drill:
	$(PYTHON) scripts/recovery_drill.py
	$(PYTHON) scripts/recovery_drill.py --together --partial
storage-lab:
	test -n "$(BASELINE_DIR)"
	$(PYTHON) scripts/storage_lab.py --baseline-dir "$(BASELINE_DIR)" --output "reports/storage-$$(date +%s)"

.PHONY: recovery-windows
recovery-windows: recovery-drill
	$(PYTHON) scripts/recovery_drill.py --phase startup
	$(PYTHON) scripts/recovery_drill.py --phase staged --together --interrupt-recovery
