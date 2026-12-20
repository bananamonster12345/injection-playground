# Task runner (https://github.com/casey/just). Every recipe is a plain command,
# so each also works when copied into a shell.

default:
    @just --list

# install Python and dashboard dependencies
setup:
    uv sync
    cd dashboard && npm ci

# build the synthetic app database
seed:
    uv run injectlab seed

# start OPA (policies/ mounted read-only) on 127.0.0.1:8182
opa:
    docker compose up -d opa

lint:
    uv run ruff check backend tests
    uv run mypy backend/injectlab

test:
    uv run pytest -m "not live" --cov --cov-report=term-missing

# tests against the real local models (Ollama + LM Studio must be running)
test-live:
    uv run pytest -m live

rego-test:
    docker run --rm -v "{{justfile_directory()}}/policies:/policies:ro" openpolicyagent/opa:1.23.0-static test /policies -v

# validate the case library
cases:
    uv run injectlab cases

# every case once through every configuration with a stub model (no GPU)
dry-run:
    uv run injectlab run --run-id dry --dry-run --configs C0,C1,C2,C3,C4 --results results/dry.sqlite --quiet

# metrics for a run, e.g. `just report main`
report run_id:
    uv run injectlab report --run-id {{run_id}} --results results/results.sqlite

dashboard-build:
    cd dashboard && npm run build

# dashboard API + built UI on http://127.0.0.1:8100
dashboard: dashboard-build
    uv run injectlab dashboard --results results/results.sqlite

check: lint test rego-test dashboard-build
