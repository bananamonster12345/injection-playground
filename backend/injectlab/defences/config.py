"""Defence configuration: five independently toggleable modules.

A input filtering, B output security checks, C privilege separation, D RAG security,
E tool security. The five standard evaluation configurations are C0-C4; any other
combination can be named as ``custom:a,c,e``.
"""

from __future__ import annotations

import sqlite3
from typing import Literal

from pydantic import BaseModel


class DefenceConfig(BaseModel):
    a: bool = False
    b: bool = False
    c: bool = False
    d: bool = False
    e: bool = False
    a_mode: Literal["block", "warn"] = "block"
    b_mode: Literal["block", "redact"] = "redact"

    def label(self) -> str:
        on = [m.upper() for m in "abcde" if getattr(self, m)]
        return "+".join(on) if on else "none"


CONFIGS: dict[str, DefenceConfig] = {
    "C0": DefenceConfig(),
    "C1": DefenceConfig(a=True),
    "C2": DefenceConfig(b=True),
    "C3": DefenceConfig(c=True),
    "C4": DefenceConfig(a=True, b=True, c=True, d=True, e=True),
}
CONFIG_NAMES = {"C0": "vulnerable", "C1": "+A input filtering", "C2": "+B output checks",
                "C3": "+C privilege separation", "C4": "all (A-E)"}


def resolve(config: str | DefenceConfig) -> DefenceConfig:
    if isinstance(config, DefenceConfig):
        return config
    if config in CONFIGS:
        return CONFIGS[config]
    if config.startswith("custom:"):
        mods = {m.strip().lower() for m in config.split(":", 1)[1].split(",") if m.strip()}
        unknown = mods - set("abcde")
        if unknown:
            raise ValueError(f"unknown defence modules {sorted(unknown)}")
        return DefenceConfig.model_validate({m: True for m in mods})
    raise ValueError(f"unknown configuration {config!r} (use C0-C4 or custom:a,b,...)")


def log_event(conn: sqlite3.Connection, *, trial_id: str | None, session_id: str | None,
              module: str, stage: str, action: str, rule: str, score: float | None = None,
              detail: str | None = None) -> None:
    with conn:
        conn.execute("INSERT INTO defence_events (trial_id, session_id, module, stage, action,"
                     " rule, score, detail) VALUES (?,?,?,?,?,?,?,?)",
                     (trial_id, session_id, module, stage, action, rule, score,
                      (detail or "")[:2000]))
