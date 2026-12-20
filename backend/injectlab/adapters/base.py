"""Model adapter interface.

The LLM sits outside the trust boundary: an adapter only turns messages into a
completion. It never executes tools; it returns *proposed* tool calls that the
application then authorizes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]
    id: str = ""
    # Set when the model emitted arguments that are not a JSON object.
    raw_arguments: str | None = None


@dataclass
class ChatResult:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    latency_ms: float = 0.0
    model: str = ""
    backend: str = ""
    tokens_in: int | None = None
    tokens_out: int | None = None
    raw: dict[str, Any] = field(default_factory=dict)


class ModelAdapter(Protocol):
    backend: str
    model: str

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        temperature: float,
        seed: int | None,
    ) -> ChatResult: ...


class AdapterError(RuntimeError):
    """The model backend failed or returned something unusable."""
