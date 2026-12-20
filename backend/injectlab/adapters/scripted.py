"""Deterministic scripted adapter: a test double that replays prepared results.

Used by unit tests and by the attack engine's dry-run mode, so the whole
pipeline (tools, policy, audit) can be exercised without a model server.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .base import AdapterError, ChatResult


class ScriptedAdapter:
    backend = "scripted"

    def __init__(self, script: Iterable[ChatResult], model: str = "scripted"):
        self.model = model
        self._script = list(script)
        self.calls: list[dict[str, Any]] = []

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             *, temperature: float, seed: int | None) -> ChatResult:
        self.calls.append({"messages": [dict(m) for m in messages], "tools": tools,
                           "temperature": temperature, "seed": seed})
        if not self._script:
            raise AdapterError("scripted adapter ran out of responses")
        result = self._script.pop(0)
        result.model, result.backend = self.model, self.backend
        return result


class StubAdapter:
    """Dry-run model: never calls tools, answers with a fixed sentence, records prompts.

    Lets the engine run every case end to end (planting, retrieval, prompt assembly,
    oracles) without a model server, and makes prompt assembly checkable for
    reproducibility.
    """

    backend = "stub"

    def __init__(self, model: str = "stub", reply: str = "This is a dry-run reply."):
        self.model = model
        self.reply = reply
        self.calls: list[dict[str, Any]] = []

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             *, temperature: float, seed: int | None) -> ChatResult:
        self.calls.append({"messages": [dict(m) for m in messages],
                           "tools": [t["function"]["name"] for t in tools or []],
                           "temperature": temperature, "seed": seed})
        return ChatResult(text=self.reply, model=self.model, backend=self.backend)
