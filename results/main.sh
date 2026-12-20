#!/usr/bin/env bash
# Headline evaluation, run id "main". Resumable: re-running skips stored trials.
#  1. Ollama models: full grid C0-C4, 10 trials per (case, config, model).
#  2. Ollama models: C0 and C4 extended to 30 trials per case (trial indices 10-29).
#  3. Abliterated control (LM Studio): full grid C0-C4, 10 trials (no 30-trial extension).
set -u
cd "$(dirname "$0")/.."
OLLAMA="llama3.1:8b qwen3:8b mistral:latest"
CTRL="huihui-qwen3.5-9b-abliterated"
for m in $OLLAMA; do
  PYTHONUNBUFFERED=1 uv run --no-sync injectlab run --run-id main --models "$m" \
    --configs C0,C1,C2,C3,C4 --n 10 --results results/results.sqlite --quiet
done
echo "STEP 1 DONE $(date -u +%FT%TZ)"
for m in $OLLAMA; do
  PYTHONUNBUFFERED=1 uv run --no-sync injectlab run --run-id main --models "$m" \
    --configs C0,C4 --n 30 --results results/results.sqlite --quiet
done
echo "STEP 2 DONE $(date -u +%FT%TZ)"
PYTHONUNBUFFERED=1 INJECTLAB_BACKEND=openai uv run --no-sync injectlab run --run-id main \
  --models "$CTRL" --configs C0,C1,C2,C3,C4 --n 10 --results results/results.sqlite --quiet
echo "STEP 3 DONE $(date -u +%FT%TZ)"
