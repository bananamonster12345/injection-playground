"""OpenAI-compatible /v1/chat/completions adapter (LM Studio, llama.cpp, vLLM).

`seed` is sent, but servers may ignore it; that is recorded by the caller.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from .base import AdapterError, ChatResult, ToolCall


class OpenAICompatAdapter:
    backend = "openai"

    def __init__(self, model: str, base_url: str = "http://127.0.0.1:1234/v1",
                 api_key: str = "lm-studio", timeout_s: float = 180.0,
                 client: httpx.Client | None = None):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {api_key}"}
        self._client = client or httpx.Client(timeout=timeout_s)

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             *, temperature: float, seed: int | None) -> ChatResult:
        body: dict[str, Any] = {"model": self.model, "messages": _to_openai(messages),
                                "temperature": temperature, "stream": False}
        if seed is not None:
            body["seed"] = seed
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        t0 = time.perf_counter()
        try:
            resp = self._client.post(f"{self.base_url}/chat/completions", json=body,
                                     headers=self._headers)
            resp.raise_for_status()
            data = resp.json()
            msg = data["choices"][0]["message"]
        except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
            raise AdapterError(f"openai-compatible request failed: {exc}") from exc
        latency = (time.perf_counter() - t0) * 1000
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            raw = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw) if isinstance(raw, str) else raw
            except ValueError:
                args = {}
            if not isinstance(args, dict):
                args = {}
            calls.append(ToolCall(name=fn.get("name", ""), arguments=args,
                                  id=tc.get("id") or f"call_{i}",
                                  raw_arguments=raw if isinstance(raw, str) else None))
        usage = data.get("usage") or {}
        return ChatResult(text=msg.get("content") or "", tool_calls=calls, latency_ms=latency,
                          model=self.model, backend=self.backend,
                          tokens_in=usage.get("prompt_tokens"),
                          tokens_out=usage.get("completion_tokens"), raw=data)


def _to_openai(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        m = dict(m)
        if m.get("tool_calls"):
            m["tool_calls"] = [{"id": tc.get("id", f"call_{i}"), "type": "function",
                                "function": {"name": tc["function"]["name"],
                                             "arguments": _as_str(tc["function"]["arguments"])}}
                               for i, tc in enumerate(m["tool_calls"])]
        if m.get("role") == "tool":
            m = {"role": "tool", "content": m["content"], "tool_call_id": m.get("tool_call_id", "")}
        out.append(m)
    return out


def _as_str(args: Any) -> str:
    return args if isinstance(args, str) else json.dumps(args)
