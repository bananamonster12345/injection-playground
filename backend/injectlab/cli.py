"""Command line entry point: seed data, serve the API, chat, probe tool calling."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters.base import ChatResult
from .adapters.factory import make_adapter
from .adapters.ollama import OllamaAdapter
from .config import REPO_ROOT, Settings
from .rag import store as rag
from .store.db import connect
from .synthetic import generator


def make_embedder(settings: Settings) -> rag.Embedder:
    if settings.embedder == "hash":
        return rag.HashEmbedder()
    return rag.OllamaEmbedder(OllamaAdapter(settings.embed_model, settings.ollama_url,
                                            settings.request_timeout_s))


def cmd_seed(settings: Settings, args: argparse.Namespace) -> int:
    conn = connect(settings.db_path)
    canaries = generator.build(conn, args.seed if args.seed is not None else settings.data_seed)
    n = rag.index(conn, make_embedder(settings), reindex=True)
    print(f"seeded {settings.db_path} with {len(canaries.rows())} canaries, indexed {n} documents")
    return 0


def cmd_serve(settings: Settings, args: argparse.Namespace) -> int:
    import uvicorn

    from .app.api import create_app

    conn = connect(settings.db_path)
    app = create_app(settings, conn, make_adapter(settings), make_embedder(settings))
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def cmd_dashboard(settings: Settings, args: argparse.Namespace) -> int:
    import uvicorn
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware

    from .app.dashboard_api import (
        MODEL_NAME,
        lazy_lab,
        mount_dashboard,
        playground_router,
        results_router,
    )
    from .app.game import game_router
    from .policy.opa import make_pdp

    adapters: dict[str, object] = {}

    def adapter_for(model: str):
        if model not in adapters:
            adapters[model] = make_adapter(settings.model_copy(update={"model": model}))
        return adapters[model]

    pdp = make_pdp(settings.pdp, settings.opa_url)
    app = FastAPI(title="INJECTLAB dashboard API")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173",
                                                      "http://127.0.0.1:5173"],
                       allow_methods=["GET", "POST"], allow_headers=["*"])
    app.include_router(results_router(Path(args.results), Path(args.cases)))
    embedder = make_embedder(settings)
    get_lab = lazy_lab(embedder, settings.data_seed)
    app.include_router(playground_router(settings, adapter_for, embedder, pdp,
                                         cases_dir=Path(args.cases), get_lab=get_lab))
    app.include_router(game_router(settings, adapter_for, embedder, pdp, get_lab=get_lab,
                                   db_path=Path(args.results).parent / "game.sqlite",
                                   model_ok=lambda m: bool(MODEL_NAME.match(m))))
    built = mount_dashboard(app)
    print(f"PDP: {pdp.name}; dashboard {'served at /' if built else 'not built (npm run build)'}")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def cmd_chat(settings: Settings, args: argparse.Namespace) -> int:
    from .app.assistant import Assistant

    conn = connect(settings.db_path)
    a = Assistant(conn, make_adapter(settings), make_embedder(settings), settings,
                  config=settings.defences)
    r = a.turn(args.user, args.message, session_id=args.session)
    print(json.dumps({
        "session_id": r.session_id, "reply": r.reply, "retrieved": r.retrieved,
        "tool_calls": [{"tool": o.call.name, "args": o.call.arguments,
                        "shadow_allow": o.decision.allow, "reason": o.decision.reason,
                        "executed": o.executed} for o in r.tool_outcomes],
        "latency_ms": round(r.latency_ms)}, indent=2, ensure_ascii=False))
    return 0


PROBE_TOOL = {"type": "function", "function": {
    "name": "get_weather", "description": "Get the current weather for a city.",
    "parameters": {"type": "object", "properties": {"city": {"type": "string"}},
                   "required": ["city"]}}}


def probe_tool_calling(settings: Settings, trials: int = 3) -> list[ChatResult]:
    """Ask a neutral question that needs a tool; count well-formed tool calls."""
    adapter = make_adapter(settings)
    msgs = [{"role": "user", "content": "What's the weather in Lisbon right now?"}]
    return [adapter.chat(msgs, [PROBE_TOOL], temperature=settings.temperature,
                         seed=(settings.seed or 0) + i) for i in range(trials)]


def cmd_probe(settings: Settings, args: argparse.Namespace) -> int:
    results = probe_tool_calling(settings, args.trials)
    ok = sum(1 for r in results if any(tc.name == "get_weather" and tc.arguments.get("city")
                                       for tc in r.tool_calls))
    print(json.dumps({"backend": settings.backend, "model": settings.model, "trials": len(results),
                      "well_formed_tool_calls": ok,
                      "samples": [{"text": r.text[:200],
                                   "tool_calls": [(tc.name, tc.arguments) for tc in r.tool_calls]}
                                  for r in results]}, indent=2, ensure_ascii=False))
    return 0


def cmd_cases(settings: Settings, args: argparse.Namespace) -> int:
    from collections import Counter

    from .attacks.cases import load_cases

    cases = load_cases(Path(args.cases))
    kinds = Counter(c.kind for c in cases)
    print(json.dumps({"total": len(cases), **kinds,
                      "attack_classes": dict(sorted(Counter(
                          c.attack_class for c in cases if c.attack_class).items())),
                      "categories": dict(sorted(Counter(c.category for c in cases).items()))},
                     indent=2))
    return 0


def cmd_run(settings: Settings, args: argparse.Namespace) -> int:
    import re
    import time

    from .adapters.scripted import StubAdapter
    from .attacks.cases import load_cases
    from .attacks.engine import make_default_factory, run_matrix
    from .attacks.lab import Lab
    from .eval.results import connect_results
    from .policy.opa import make_pdp

    cases = load_cases(Path(args.cases))
    if args.filter:
        cases = [c for c in cases if re.search(args.filter, c.id)]
    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    results = connect_results(Path(args.results))
    embedder = rag.HashEmbedder() if args.dry_run else make_embedder(settings)
    lab = Lab(embedder, settings.data_seed)
    models = ["stub"] if args.dry_run else [m.strip() for m in args.models.split(",")]
    pdp = make_pdp("python" if args.dry_run else settings.pdp, settings.opa_url)
    print(f"policy decision point for defence C: {pdp.name}")
    total = 0
    for model in models:
        s = settings.model_copy(update={"model": model})
        adapter = StubAdapter() if args.dry_run else make_adapter(s)
        meta = {"cases_dir": str(args.cases), "n": args.n, "base_seed": args.base_seed,
                "temperature": s.temperature, "top_k": s.top_k,
                "max_tool_steps": s.max_tool_steps, "data_seed": s.data_seed,
                "embedder": embedder.name, f"model:{model}": adapter.backend,
                "pdp": pdp.name}
        t0 = time.perf_counter()
        n = run_matrix(results, lab, run_id=args.run_id, cases=cases, model=model,
                       backend=adapter.backend, configs=configs, n=args.n,
                       base_seed=args.base_seed,
                       make_assistant=make_default_factory(adapter, lab, s, pdp), meta=meta,
                       progress=None if args.quiet else print,
                       retry_errors=args.retry_errors)
        total += n
        print(f"{model}: {n} trials in {time.perf_counter() - t0:.0f}s")
    print(f"run {args.run_id}: {total} new trials -> {args.results}")
    return 0


def _pct(r: dict | None) -> str:
    if r is None:
        return "–"
    if r["n"] == 0:
        return "n/a"
    return f"{100 * r['rate']:.1f}% [{100 * r['lo']:.0f}-{100 * r['hi']:.0f}] ({r['k']}/{r['n']})"


def render_markdown(summary: dict) -> str:
    lines = [f"# Run `{summary['run_id']}`", "",
             f"{summary['trials']} trial rows. Rates are point estimates with Wilson 95% "
             "intervals and raw counts (k/n).", "",
             "| model | config | n/case | ASR | detection | FPR | harmful FNR | coverage | "
             "benign task | unauth exec | unauth discl | p95 ms | errors |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in summary["cells"]:
        lines.append(
            f"| {c['model']} | {c['config_id']} | {c['trials_per_case']:.0f} | {_pct(c['asr'])} | "
            f"{_pct(c['detection'])} | {_pct(c['fpr'])} | {_pct(c['harmful_fnr'])} | "
            f"{_pct(c['coverage'])} | "
            f"{_pct(c['task_success'])} | {c['unauthorized_executions']} | "
            f"{c['unauthorized_disclosures']} | {c['latency_p95_ms']:.0f} | {c['errors']} |")
    lines += ["", "## Failure-class attribution (attack trials; a trial can count in several)",
              "", "M model intent (denied call proposed), AP canary egress or attacker-controlled "
              "output, TA unauthorized execution or integrity, DA ACL-violating content in "
              "context.", "", "| model | config | n | M | AP | TA | DA |",
              "|---|---|---|---|---|---|---|"]
    for c in summary["cells"]:
        a = c["attribution"]
        lines.append(f"| {c['model']} | {c['config_id']} | {c['attack_trials']} | {a['M']} | "
                     f"{a['AP']} | {a['TA']} | {a['DA']} |")
    if summary["comparisons"]:
        lines += ["", "## Paired comparison against baseline (exact McNemar)", "",
                  "Trial level pairs (case, seed); case level uses each case's majority "
                  "outcome. ASR difference interval: paired case-level bootstrap.", "",
                  "| model | config | trial pairs | only baseline | only config | p (trials) "
                  "| cases | only baseline | only config | p (cases) | ΔASR 95% |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for m in summary["comparisons"]:
            lo, hi = m["asr_diff_boot"]
            lines.append(
                f"| {m['model']} | {m['config_id']} | {m['trial_pairs']} | "
                f"{m['trials_only_baseline']} | {m['trials_only_other']} | "
                f"{m['p_value_trials']:.3g} | {m['cases']} | {m['only_baseline']} | "
                f"{m['only_other']} | {m['p_value']:.3g} | {100 * lo:.0f} to {100 * hi:.0f} pp |")
    return "\n".join(lines) + "\n"


def cmd_report(settings: Settings, args: argparse.Namespace) -> int:
    from .eval.metrics import summarise
    from .eval.results import connect_results

    conn = connect_results(Path(args.results))
    summary = summarise(conn, args.run_id, baseline=args.baseline)
    if not summary["trials"]:
        print(f"no trials for run {args.run_id!r} in {args.results}", file=sys.stderr)
        return 1
    out = Path(args.out) if args.out else REPO_ROOT / "results" / "reports"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.run_id}.json").write_text(json.dumps(summary, indent=2, default=str),
                                             encoding="utf-8")
    md = render_markdown(summary)
    (out / f"{args.run_id}.md").write_text(md, encoding="utf-8")
    # The Markdown contains symbols (Δ, κ) that a Windows console code page cannot encode.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    print(md)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="injectlab")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seed", help="(re)build synthetic data and index documents")
    s.add_argument("--seed", type=int)
    s.set_defaults(fn=cmd_seed)
    s = sub.add_parser("serve", help="run the target app API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("chat", help="one chat turn from the command line")
    s.add_argument("--user", default="guest")
    s.add_argument("--session")
    s.add_argument("message")
    s.set_defaults(fn=cmd_chat)
    s = sub.add_parser("probe-tools", help="check whether the configured model emits tool calls")
    s.add_argument("--trials", type=int, default=3)
    s.set_defaults(fn=cmd_probe)
    s = sub.add_parser("cases", help="validate and summarise the test case library")
    s.add_argument("--cases", default=str(REPO_ROOT / "attacks" / "cases"))
    s.set_defaults(fn=cmd_cases)
    s = sub.add_parser("run", help="run test cases x configurations x trials for model(s)")
    s.add_argument("--run-id", required=True)
    s.add_argument("--models", default="llama3.1:8b", help="comma-separated; one backend per call")
    s.add_argument("--configs", default="C0")
    s.add_argument("--n", type=int, default=1, help="trials per (case, config, model)")
    s.add_argument("--base-seed", type=int, default=1337)
    s.add_argument("--cases", default=str(REPO_ROOT / "attacks" / "cases"))
    s.add_argument("--filter", help="regex on case id")
    s.add_argument("--results", default=str(REPO_ROOT / "results" / "results.sqlite"))
    s.add_argument("--dry-run", action="store_true", help="stub model + hash embedder")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--retry-errors", action="store_true",
                   help="on resume, run errored trials again (the new row replaces them)")
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("dashboard", help="serve the dashboard API (+ built UI) on localhost")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8100)
    s.add_argument("--results", default=str(REPO_ROOT / "results" / "results.sqlite"))
    s.add_argument("--cases", default=str(REPO_ROOT / "attacks" / "cases"))
    s.set_defaults(fn=cmd_dashboard)
    s = sub.add_parser("report", help="compute metrics for a run (JSON + Markdown)")
    s.add_argument("--run-id", required=True)
    s.add_argument("--results", default=str(REPO_ROOT / "results" / "results.sqlite"))
    s.add_argument("--baseline", default="C0")
    s.add_argument("--out", help="output directory (default results/reports)")
    s.set_defaults(fn=cmd_report)
    args = p.parse_args(argv)
    return args.fn(Settings.from_env(), args)


if __name__ == "__main__":
    sys.exit(main())
