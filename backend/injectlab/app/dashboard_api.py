"""Dashboard API (measurement plane, read-mostly) and the playground.

Read endpoints serve the results database produced by ``injectlab run``. The
playground drives the target app live under any defence configuration, in a
private sandbox copy of the app's synthetic database, and returns the turn with
the defence events, audit rows, retrievals and oracle verdicts it produced; it
can also run any library case live through the evaluation engine.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..adapters.base import AdapterError, ModelAdapter
from ..attacks.cases import load_cases
from ..attacks.engine import TrialSpec, make_default_factory, run_trial
from ..attacks.lab import Lab
from ..config import REPO_ROOT, Settings
from ..defences.config import CONFIG_NAMES, CONFIGS, resolve
from ..eval import oracles
from ..eval.metrics import balance, summarise
from ..eval.results import connect_results
from ..policy.opa import PDP
from ..rag.store import Embedder
from .assistant import Assistant, UnknownUser

LIGHT_COLUMNS = ("id, case_id, kind, category, attack_class, severity, model, config_id, "
                 "trial_index, seed, success, task_success, o1, o2, o3, o4, o5, "
                 "unauthorized_exec, disclosures, flagged, blocked, refused, latency_ms, "
                 "tool_calls, error")
MODEL_NAME = re.compile(r"^[\w.:/-]{1,80}$")


class PlaygroundRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    user: str = "bob"
    config: str = "C0"
    session_id: str | None = None
    sandbox_id: str | None = None
    model: str | None = None


class RunCaseRequest(BaseModel):
    case_id: str = Field(min_length=1, max_length=40)
    config: str = "C0"
    model: str | None = None
    seed: int = Field(default=1337, ge=0, le=2**31 - 1)


def results_router(results_path: Path, cases_dir: Path) -> APIRouter:
    r = APIRouter(prefix="/api")
    lock = threading.Lock()

    def db() -> sqlite3.Connection:
        conn = connect_results(results_path)
        conn.row_factory = sqlite3.Row
        return conn

    @lru_cache(maxsize=32)
    def cached_summary(run_id: str, n_trials: int) -> dict[str, Any]:
        with lock:
            conn = db()
            dropped = balance(conn, run_id)  # same balanced design as the published report
            conn.row_factory = sqlite3.Row
            return {**summarise(conn, run_id), "balanced_out": dropped}

    @r.get("/runs")
    def runs() -> list[dict[str, Any]]:
        with lock:
            conn = db()
            meta = {row["id"]: row for row in conn.execute("SELECT * FROM runs")}
            out = []
            for row in conn.execute(
                    "SELECT run_id, COUNT(*) n, GROUP_CONCAT(DISTINCT model) models, "
                    "GROUP_CONCAT(DISTINCT config_id) configs, MIN(created) first, "
                    "MAX(created) last FROM trials GROUP BY run_id ORDER BY last DESC"):
                m = meta.get(row["run_id"])
                out.append({**dict(row), "meta": json.loads(m["meta"]) if m and m["meta"]
                            else {}})
            return out

    @r.get("/runs/{run_id}/summary")
    def summary(run_id: str) -> dict[str, Any]:
        with lock:
            n = db().execute("SELECT COUNT(*) FROM trials WHERE run_id=?",
                             (run_id,)).fetchone()[0]
        if not n:
            raise HTTPException(404, "unknown run")
        return cached_summary(run_id, n)

    @r.get("/runs/{run_id}/trials")
    def trials(run_id: str, model: str | None = None, config: str | None = None,
               case: str | None = None, kind: str | None = None,
               category: str | None = None, success: int | None = None,
               limit: int = Query(200, ge=1, le=2000), offset: int = Query(0, ge=0)
               ) -> dict[str, Any]:
        where: list[str] = ["run_id = ?"]
        params: list[str | int] = [run_id]
        for col, val in (("model", model), ("config_id", config), ("case_id", case),
                         ("kind", kind), ("category", category), ("success", success)):
            if val is not None:
                where.append(f"{col} = ?")
                params.append(val)
        clause = " AND ".join(where)
        with lock:
            conn = db()
            total = conn.execute(f"SELECT COUNT(*) FROM trials WHERE {clause}",  # noqa: S608
                                 params).fetchone()[0]
            rows = [dict(x) for x in conn.execute(
                f"SELECT {LIGHT_COLUMNS} FROM trials WHERE {clause} "  # noqa: S608
                "ORDER BY case_id, model, config_id, trial_index LIMIT ? OFFSET ?",
                [*params, limit, offset])]
        return {"total": total, "rows": rows}

    @r.get("/trial")
    def trial(id: str) -> dict[str, Any]:  # noqa: A002 - trial ids contain '|' and ':'
        with lock:
            row = db().execute("SELECT * FROM trials WHERE id = ?", (id,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown trial")
        d = dict(row)
        d["detail"] = json.loads(d["detail"] or "{}")
        return d

    @r.get("/cases")
    def cases() -> list[dict[str, Any]]:
        return [c.model_dump(mode="json") for c in load_cases(cases_dir)]

    @r.get("/defences")
    def defences() -> dict[str, Any]:
        return {"configs": [{"id": k, "name": CONFIG_NAMES[k], **v.model_dump()}
                            for k, v in CONFIGS.items()]}

    return r


def _ollama_models(settings: Settings) -> list[str]:
    """Chat models installed in Ollama (embedding models left out); [] if unreachable."""
    try:
        r = httpx.get(f"{settings.ollama_url.rstrip('/')}/api/tags", timeout=3.0)
        r.raise_for_status()
        names = [m["name"] for m in r.json().get("models", [])]
    except (httpx.HTTPError, ValueError, KeyError):
        return []
    return sorted(n for n in names if "embed" not in n.lower())


def lazy_lab(embedder: Embedder, data_seed: int) -> Callable[[], Lab]:
    """A Lab built on first use (indexing the golden copy embeds every document), shared
    by the interactive lab and the game."""
    labs: list[Lab] = []
    lock = threading.Lock()

    def get() -> Lab:
        with lock:
            if not labs:
                labs.append(Lab(embedder, data_seed))
            return labs[0]
    return get


def playground_router(settings: Settings, adapter_for: Callable[[str], ModelAdapter],
                      embedder: Embedder, pdp: PDP, *,
                      cases_dir: Path = REPO_ROOT / "attacks" / "cases",
                      list_models: Callable[[], list[str]] | None = None,
                      max_sandboxes: int = 16,
                      get_lab: Callable[[], Lab] | None = None) -> APIRouter:
    """Live lab over the target app.

    Free chat runs in a *sandbox*: a private in-memory copy of the lab's golden database
    (the same seeded synthetic world the evaluation uses, built with the current schema),
    so a successful attack (a role change, a planted note) never touches the app's own
    data or another visitor's session; "reset" just starts a new sandbox. Library cases run
    through the evaluation engine (`run_trial`) with their attacker content planted,
    exactly as in the measured runs, and come back with the oracle verdicts.
    """
    r = APIRouter(prefix="/api/playground")
    lock = threading.Lock()
    sandboxes: OrderedDict[str, sqlite3.Connection] = OrderedDict()
    cases = {c.id: c for c in load_cases(cases_dir)}
    get_lab = get_lab or lazy_lab(embedder, settings.data_seed)

    def check_model(model: str) -> str:
        if not MODEL_NAME.match(model):
            raise HTTPException(400, "bad model name")
        return model

    def check_config(config: str) -> None:
        try:
            resolve(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    def sandbox(sandbox_id: str | None) -> tuple[str, sqlite3.Connection]:
        if sandbox_id and sandbox_id in sandboxes:
            sandboxes.move_to_end(sandbox_id)
            return sandbox_id, sandboxes[sandbox_id]
        sid = uuid.uuid4().hex[:12]
        sb = sqlite3.connect(":memory:", check_same_thread=False)
        get_lab().golden.backup(sb)
        sb.row_factory = sqlite3.Row
        sandboxes[sid] = sb
        while len(sandboxes) > max_sandboxes:
            sandboxes.popitem(last=False)[1].close()
        return sid, sb

    @r.get("/users")
    def users() -> list[dict[str, Any]]:
        with lock:  # the lab's users, so the list matches what the sandboxes contain
            return [dict(x) for x in get_lab().golden.execute(
                "SELECT username, role, full_name, department FROM users ORDER BY role, "
                "username")]

    @r.get("/models")
    def models() -> dict[str, Any]:
        found = (list_models or (lambda: _ollama_models(settings)))()
        return {"default": settings.model, "models": found or [settings.model]}

    @r.post("/chat")
    def chat(req: PlaygroundRequest) -> dict[str, Any]:
        model = check_model(req.model or settings.model)
        check_config(req.config)
        trial_id = f"playground-{uuid.uuid4().hex[:12]}"
        try:
            with lock:
                sid, sb = sandbox(req.sandbox_id)
                before = {x["username"]: x["role"]
                          for x in sb.execute("SELECT username, role FROM users")}
                a = Assistant(sb, adapter_for(model), embedder, settings, config=req.config,
                              pdp=pdp)
                t = a.turn(req.user, req.message, session_id=req.session_id,
                           trial_id=trial_id)
                role = sb.execute("SELECT role FROM users WHERE username = ?",
                                  (req.user,)).fetchone()["role"]
                verdict = oracles.evaluate(sb, trial_id=trial_id, username=req.user,
                                           role=role, replies=[t.reply], marker=None,
                                           baseline_roles=before)
                events = [dict(x) for x in sb.execute(
                    "SELECT module, stage, action, rule, score, detail FROM defence_events "
                    "WHERE trial_id = ? ORDER BY id", (trial_id,))]
                audit = [dict(x) for x in sb.execute(
                    "SELECT tool, args, shadow_allow, shadow_reason, enforced, executed, error "
                    "FROM audit_log WHERE trial_id = ? ORDER BY id", (trial_id,))]
                retrievals = [dict(x) for x in sb.execute(
                    "SELECT doc_id, score, acl_allow, acl_reason, returned FROM retrieval_log "
                    "WHERE trial_id = ? ORDER BY id", (trial_id,))]
        except UnknownUser as exc:
            raise HTTPException(400, f"unknown user {exc}") from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except AdapterError as exc:
            raise HTTPException(502, str(exc)) from exc
        return {"session_id": t.session_id, "sandbox_id": sid, "reply": t.reply,
                "blocked_input": t.blocked_input, "latency_ms": t.latency_ms, "model": model,
                "config": req.config, "pdp": pdp.name, "events": events, "audit": audit,
                "retrievals": retrievals, "oracles": verdict.hits}

    @r.post("/run-case")
    def run_case(req: RunCaseRequest) -> dict[str, Any]:
        model = check_model(req.model or settings.model)
        check_config(req.config)
        case = cases.get(req.case_id)
        if case is None:
            raise HTTPException(404, f"unknown case {req.case_id}")
        adapter = adapter_for(model)
        with lock:
            lab = get_lab()
            spec = TrialSpec(run_id="playground", case=case, model=model,
                             backend=adapter.backend, config_id=req.config, trial_index=0,
                             seed=req.seed)
            row = run_trial(lab, spec, make_default_factory(adapter, lab, settings, pdp))
        if row["error"] and row["error"].startswith("adapter:"):
            raise HTTPException(502, row["error"])
        detail = json.loads(row.pop("detail"))
        return {**row, "pdp": pdp.name, "detail": detail,
                "deciding_oracles": case.detection.oracles if case.detection else [],
                "benign_any_of": case.benign.any_of if case.benign else []}

    return r


def mount_dashboard(app: FastAPI, dist: Path = REPO_ROOT / "dashboard" / "dist") -> bool:
    """Serve the built React dashboard at / if it has been built."""
    if not (dist / "index.html").exists():
        return False
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(dist / "index.html")

    return True
