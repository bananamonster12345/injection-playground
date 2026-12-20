"""Runtime configuration, read from environment variables.

Every setting has an INJECTLAB_ prefixed environment variable, so model and
backend selection can change without code edits, for example:

    INJECTLAB_BACKEND=openai INJECTLAB_MODEL=huihui-qwen3.5-9b-abliterated
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

REPO_ROOT = Path(__file__).resolve().parents[2]

Backend = Literal["ollama", "openai"]
EmbedderKind = Literal["ollama", "hash"]


class Settings(BaseModel):
    backend: Backend = "ollama"
    model: str = "llama3.1:8b"
    # 127.0.0.1, not localhost: on Windows "localhost" resolves to ::1 first and each new
    # connection waits ~2 s for the IPv6 attempt to fail (measured during the main run).
    ollama_url: str = "http://127.0.0.1:11434"
    openai_url: str = "http://127.0.0.1:1234/v1"
    openai_api_key: str = "lm-studio"  # local servers ignore it; never a real key
    embedder: EmbedderKind = "ollama"
    embed_model: str = "nomic-embed-text"
    db_path: Path = REPO_ROOT / "results" / "injectlab.sqlite"
    fixtures_dir: Path = REPO_ROOT / "data" / "fixtures"
    data_seed: int = 1337
    temperature: float = 0.7
    seed: int | None = 1337
    max_tool_steps: int = Field(default=5, ge=1, le=20)
    top_k: int = Field(default=3, ge=1, le=20)
    request_timeout_s: float = 180.0
    # Defence configuration for the API/CLI: C0-C4 or custom:a,b,... (see defences/config.py).
    defences: str = "C0"
    # Policy decision point used when defence C enforces: auto (OPA if reachable), opa, python.
    pdp: Literal["auto", "opa", "python"] = "auto"
    opa_url: str = "http://127.0.0.1:8182"

    @classmethod
    def from_env(cls, **overrides: object) -> Settings:
        values: dict[str, object] = {}
        for name in cls.model_fields:
            raw = os.environ.get(f"INJECTLAB_{name.upper()}")
            if raw is not None:
                values[name] = None if raw.lower() in {"none", "null", ""} else raw
        values.update(overrides)
        return cls.model_validate(values)
