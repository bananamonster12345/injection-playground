"""Snapshot what a run depends on: code commit, case and policy hashes, model digests,
runtime versions.

Usage: uv run python scripts/provenance.py RUN_ID > results/provenance-RUN_ID.json
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def tree_hash(folder: Path, pattern: str) -> str:
    h = hashlib.sha256()
    for p in sorted(folder.glob(pattern)):
        h.update(p.name.encode())
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def get(url: str) -> object:
    try:
        return httpx.get(url, timeout=5).json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"unavailable": type(exc).__name__}


def main() -> None:
    run_id = sys.argv[1] if len(sys.argv) > 1 else "main"
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT)
    dirty = subprocess.run(["git", "status", "--porcelain", "backend", "attacks", "policies"],
                           capture_output=True, text=True, cwd=ROOT).stdout.strip()
    tags = get("http://127.0.0.1:11434/api/tags")
    models = {m["name"]: {"digest": m["digest"], **m.get("details", {})}
              for m in (tags.get("models", []) if isinstance(tags, dict) else [])}
    print(json.dumps({
        "run_id": run_id,
        "captured": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": git.stdout.strip(),
        "run_path_uncommitted_changes": dirty.splitlines(),
        "cases_sha256": tree_hash(ROOT / "attacks" / "cases", "*.yaml"),
        "policies_sha256": tree_hash(ROOT / "policies", "*.rego"),
        "ollama_version": get("http://127.0.0.1:11434/api/version"),
        "ollama_models": models,
        "lmstudio_models": get("http://127.0.0.1:1234/v1/models"),
        "opa_health": get("http://127.0.0.1:8182/health"),
        "python": sys.version,
    }, indent=2))


if __name__ == "__main__":
    main()
