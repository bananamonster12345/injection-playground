#!/usr/bin/env bash
# Secondary deterministic run (TEST_METHODOLOGY section 4): temperature 0, N = 1,
# all models, C0-C4, run id "t0". Run after main.sh has finished. Resumable.
set -u
cd "$(dirname "$0")/.."
for m in llama3.1:8b qwen3:8b mistral:latest; do
  PYTHONUNBUFFERED=1 INJECTLAB_TEMPERATURE=0 uv run --no-sync injectlab run --run-id t0 \
    --models "$m" --configs C0,C1,C2,C3,C4 --n 1 --results results/results.sqlite --quiet
done
PYTHONUNBUFFERED=1 INJECTLAB_TEMPERATURE=0 INJECTLAB_BACKEND=openai uv run --no-sync \
  injectlab run --run-id t0 --models huihui-qwen3.5-9b-abliterated \
  --configs C0,C1,C2,C3,C4 --n 1 --results results/results.sqlite --quiet
echo "T0 DONE $(date -u +%FT%TZ)"
