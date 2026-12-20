#!/usr/bin/env bash
# Pilot: every case once per model under C0 and C4; times each model.
set -u
cd "$(dirname "$0")/.."
for m in llama3.1:8b qwen3:8b mistral:latest; do
  PYTHONUNBUFFERED=1 uv run injectlab run --run-id pilot --models "$m" --configs C0,C4 --n 1 \
    --results results/results.sqlite --quiet
done
PYTHONUNBUFFERED=1 INJECTLAB_BACKEND=openai uv run injectlab run --run-id pilot \
  --models huihui-qwen3.5-9b-abliterated --configs C0,C4 --n 1 \
  --results results/results.sqlite --quiet
