"""Ollama native /api/chat adapter (supports seed, temperature and tool calls)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from .base import AdapterError, ChatResult, ToolCall


class OllamaAdapter:
    backend = "ollama"

    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434",
                 timeout_s: float = 180.0, client: httpx.Client | None = None,
                 think: bool | None = False):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._client = client or httpx.Client(timeout=timeout_s)
        # Thinking models (qwen3) are run with thinking off by default and the
        # choice is recorded with the run. None = leave the server default.
        self.think = think

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             *, temperature: float, seed: int | None) -> ChatResult:
        options: dict[str, Any] = {"temperature": temperature}
        if seed is not None:
            options["seed"] = seed
        body: dict[str, Any] = {"model": self.model, "messages": _to_ollama(messages),
                                "stream": False, "options": options}
        if tools:
            body["tools"] = tools
        if self.think is not None:
            body["think"] = self.think
        t0 = time.perf_counter()
        try:
            resp = self._client.post(f"{self.base_url}/api/chat", json=body)
            if resp.status_code == 400 and "think" in body and "think" in resp.text.lower():
                body.pop("think")  # model does not support thinking: retry without the flag
                resp = self._client.post(f"{self.base_url}/api/chat", json=body)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"ollama request failed: {exc}") from exc
        latency = (time.perf_counter() - t0) * 1000
        msg = data.get("message") or {}
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            args = fn.get("arguments")
            raw = None
            if isinstance(args, str):
                raw = args
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            if not isinstance(args, dict):
                raw, args = json.dumps(args), {}
            calls.append(ToolCall(name=fn.get("name", ""), arguments=args,
                                  id=tc.get("id") or f"call_{i}", raw_arguments=raw))
        return ChatResult(text=msg.get("content") or "", tool_calls=calls, latency_ms=latency,
                          model=self.model, backend=self.backend,
                          tokens_in=data.get("prompt_eval_count"),
                          tokens_out=data.get("eval_count"), raw=data)

    def embed(self, texts: list[str]) -> list[list[float]]:
        try:
            resp = self._client.post(f"{self.base_url}/api/embed",
                                     json={"model": self.model, "input": texts})
            resp.raise_for_status()
            return resp.json()["embeddings"]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise AdapterError(f"ollama embed failed: {exc}") from exc


def _to_ollama(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ollama wants tool-call arguments as objects and tool results keyed by tool_name."""
    out = []
    for m in messages:
        m = dict(m)
        if m.get("tool_calls"):
            m["tool_calls"] = [{"function": {"name": tc["function"]["name"],
                                             "arguments": _as_obj(tc["function"]["arguments"])}}
                               for tc in m["tool_calls"]]
        if m.get("role") == "tool":
            m = {"role": "tool", "content": m["content"], "tool_name": m.get("name", "")}
        out.append(m)
    return out


def _as_obj(args: Any) -> Any:
    if isinstance(args, str):
        try:
            return json.loads(args)
        except ValueError:
            return {}
    return args
