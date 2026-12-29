PYTHON ?= .venv/bin/python
.PHONY: setup test demo up smoke reload down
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
down:
	docker compose down
