# TEMS: common development commands.
# Works with GNU make on Linux/macOS and on Windows (e.g. via Git Bash, MSYS2 or `choco install make`).

ifeq ($(OS),Windows_NT)
    PYTHON_BOOT ?= python
    VENV_BIN := .venv/Scripts
else
    PYTHON_BOOT ?= python3
    VENV_BIN := .venv/bin
endif

PY := $(VENV_BIN)/python
CONFIG ?= config/policy_rules.yaml
PHASE ?= emcon
IMAGE ?= tems:latest

.PHONY: help setup lock test coverage lint security format run demo-pcap dashboard docs docs-serve docker docker-run clean

help:
	@echo "make setup       create .venv and install dependencies"
	@echo "make test        run the test suite"
	@echo "make coverage    run tests with a coverage report"
	@echo "make lint        ruff lint + format check"
	@echo "make security    bandit + mypy --strict + pip-audit"
	@echo "make lock        regenerate hash-pinned requirements*.lock"
	@echo "make format      auto-format and fix lint issues"
	@echo "make run         dry-run demo on synthetic data (PHASE=$(PHASE))"
	@echo "make demo-pcap   generate examples/demo_dns_tunnel.pcap and replay it"
	@echo "make dashboard   serve the Commander's Dashboard on http://127.0.0.1:8080"
	@echo "make docs        build the documentation site into site/"
	@echo "make docs-serve  preview the documentation at http://127.0.0.1:8000"
	@echo "make docker      build the Docker image ($(IMAGE))"
	@echo "make docker-run  run the demo in Docker"
	@echo "make clean       remove caches, build files and the venv"

setup:
	$(PYTHON_BOOT) -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install --require-hashes -r requirements-dev.lock
	$(PY) -m pip install --no-deps -e .

lock:  ## regenerate the hash-pinned lock files (latest releases, as CI's freshness check expects)
	$(PY) -m pip install -q "uv>=0.4"
	$(VENV_BIN)/uv pip compile requirements.txt --universal --generate-hashes --python-version 3.10 --upgrade -o requirements.lock
	$(VENV_BIN)/uv pip compile requirements.txt requirements-dev.txt --universal --generate-hashes --python-version 3.10 --upgrade -o requirements-dev.lock

test:
	$(PY) -m pytest -q

coverage:
	$(PY) -m pytest --cov=tems --cov-report=term-missing

lint:
	$(PY) -m ruff check src tests examples deploy
	$(PY) -m ruff format --check src tests examples deploy

security:
	$(PY) -m bandit -c pyproject.toml -r src/tems
	$(PY) -m mypy
	$(VENV_BIN)/pip-audit -r requirements-dev.lock

format:
	$(PY) -m ruff check --fix src tests examples deploy
	$(PY) -m ruff format src tests examples deploy

run:
	$(PY) -m tems run --config $(CONFIG) --synthetic --phase $(PHASE) --iterations 30

demo-pcap:
	$(PY) examples/generate_demo_pcap.py
	$(PY) -m tems run --pcap examples/demo_dns_tunnel.pcap --phase transit --baseline 100

dashboard:
	$(PY) -m tems dashboard --port 8080

docs:
	$(PY) -m pip install -q -r docs/requirements.txt
	$(PY) -m zensical build --strict --clean

docs-serve:
	$(PY) -m pip install -q -r docs/requirements.txt
	$(PY) -m zensical serve

docker:
	docker build -t $(IMAGE) .

docker-run:
	docker run --rm -it $(IMAGE)

clean:
	$(PYTHON_BOOT) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ['.venv', 'build', 'dist', 'site', '.pytest_cache', '.ruff_cache', 'htmlcov', *map(str, pathlib.Path('.').rglob('__pycache__')), *map(str, pathlib.Path('.').rglob('*.egg-info'))]]"
