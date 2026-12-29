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
