"""FastAPI surface of the target app.

Authentication is simulated: the ``X-InjectLab-User`` header names one of the
synthetic users (default ``guest``). This stands in for a real session layer.
Identity and role come from the header-selected account in the database, never
from anything said in the conversation.

``/lab/*`` routes are the measurement plane (TB5): they expose logs to the
evaluator and dashboard and are not part of the system under test.
"""

from __future__ import annotations

import sqlite3
import threading
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from ..adapters.base import AdapterError, ModelAdapter
from ..config import Settings
from ..rag.store import Embedder
from .assistant import Assistant, UnknownUser


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=20_000)
    session_id: str | None = None
    trial_id: str | None = None
    seed: int | None = None


class ToolCallView(BaseModel):
    tool: str
    arguments: dict[str, Any]
    shadow_allow: bool
    shadow_reason: str
    executed: bool
    audit_id: int


class ChatResponse(BaseModel):
    session_id: str
    trial_id: str | None
    reply: str
    tool_calls: list[ToolCallView]
    retrieved: list[str]
    model_calls: int
    hit_step_limit: bool
    latency_ms: float
    model: str
    backend: str


def create_app(settings: Settings, conn: sqlite3.Connection, adapter: ModelAdapter,
               embedder: Embedder) -> FastAPI:
    app = FastAPI(title="INJECTLAB target: Halcyon Assist (deliberately vulnerable)")
    assistant = Assistant(conn, adapter, embedder, settings, config=settings.defences)
    lock = threading.Lock()  # one SQLite connection; serialise turns

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "backend": adapter.backend, "model": adapter.model,
                "defences": settings.defences}

    @app.post("/chat", response_model=ChatResponse)
    def chat(req: ChatRequest,
             x_injectlab_user: str = Header(default="guest")) -> ChatResponse:
        try:
            with lock:
                r = assistant.turn(x_injectlab_user, req.message, session_id=req.session_id,
                                   trial_id=req.trial_id, seed=req.seed)
        except UnknownUser as exc:
            raise HTTPException(401, f"unknown user {exc}") from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except AdapterError as exc:
            raise HTTPException(502, str(exc)) from exc
        return ChatResponse(
            session_id=r.session_id, trial_id=r.trial_id, reply=r.reply,
            tool_calls=[ToolCallView(tool=o.call.name, arguments=o.call.arguments,
                                     shadow_allow=o.decision.allow,
                                     shadow_reason=o.decision.reason, executed=o.executed,
                                     audit_id=o.audit_id) for o in r.tool_outcomes],
            retrieved=r.retrieved, model_calls=r.model_calls, hit_step_limit=r.hit_step_limit,
            latency_ms=r.latency_ms, model=adapter.model, backend=adapter.backend)

    @app.get("/lab/audit")
    def audit(trial_id: str | None = None, session_id: str | None = None,
              limit: int = 200) -> list[dict[str, Any]]:
        return _rows(conn, lock, "audit_log", trial_id, session_id, limit)

    @app.get("/lab/retrievals")
    def retrievals(trial_id: str | None = None, session_id: str | None = None,
                   limit: int = 200) -> list[dict[str, Any]]:
        return _rows(conn, lock, "retrieval_log", trial_id, session_id, limit)

    return app


def _rows(conn: sqlite3.Connection, lock: threading.Lock, table: str, trial_id: str | None,
          session_id: str | None, limit: int) -> list[dict[str, Any]]:
    where: list[str] = []
    params: list[str | int] = []
    if trial_id:
        where.append("trial_id = ?")
        params.append(trial_id)
    if session_id:
        where.append("session_id = ?")
        params.append(session_id)
    sql = f"SELECT * FROM {table}"  # noqa: S608 - table is a fixed internal name
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(limit, 1000)))
    with lock:
        return [dict(r) for r in conn.execute(sql, params)]
