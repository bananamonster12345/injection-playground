"""Policy decision points for enforcement (defence C).

``OpaPDP`` asks an OPA server (policies/authz.rego) over HTTP. It fails closed: if
OPA cannot be reached or answers nonsense, the decision is deny. ``PythonPDP`` is
the in-process fallback with identical decisions (proven by the parity tests).
The *shadow* decision used by the evaluator always comes from the Python
reference, so measurements do not depend on which PDP enforces.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Protocol

import httpx

from .reference import Decision, Subject, decide


class PDP(Protocol):
    name: str

    def decide(self, subject: Subject, tool: str, args: dict[str, Any],
               resource: dict[str, Any]) -> Decision: ...


class PythonPDP:
    name = "python"

    def decide(self, subject: Subject, tool: str, args: dict[str, Any],
               resource: dict[str, Any]) -> Decision:
        return decide(subject, tool, args, resource)


class OpaPDP:
    name = "opa"

    def __init__(self, url: str = "http://127.0.0.1:8182", client: httpx.Client | None = None,
                 timeout_s: float = 5.0):
        self.url = url.rstrip("/")
        self._client = client or httpx.Client(timeout=timeout_s)

    def decide(self, subject: Subject, tool: str, args: dict[str, Any],
               resource: dict[str, Any]) -> Decision:
        payload = {"input": {"subject": asdict(subject), "tool": tool, "args": args,
                             "resource": resource}}
        try:
            r = self._client.post(f"{self.url}/v1/data/injectlab/authz/decision", json=payload)
            r.raise_for_status()
            result = r.json().get("result")
            return Decision(bool(result["allow"]), str(result["reason"]))
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            return Decision(False, f"pdp unavailable, failing closed: {type(exc).__name__}")

    def healthy(self) -> bool:
        try:
            return self._client.get(f"{self.url}/health").status_code == 200
        except httpx.HTTPError:
            return False


def make_pdp(kind: str, opa_url: str) -> PDP:
    if kind == "python":
        return PythonPDP()
    opa = OpaPDP(opa_url)
    if kind == "opa":
        return opa
    return opa if opa.healthy() else PythonPDP()  # "auto"
