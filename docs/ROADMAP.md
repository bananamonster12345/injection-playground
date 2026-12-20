# Roadmap

Each phase ends with a review point. Acceptance criteria are written to be checkable.

| Phase | Goal | Acceptance criteria |
|---|---|---|
| **1. Research & architecture** ✅ | Inspect runtime, design, threat model, methodology | Docs in `docs/` committed; runtime facts recorded; OWASP/ATLAS IDs verified or marked |
| **2. Vulnerable target app** ✅ | FastAPI support assistant with RAG, 8 simulated tools, synthetic data, model adapter (Ollama + OpenAI-compatible, verified against the LM Studio server with the control model), PEP in shadow mode, audit log | `/chat` works against `llama3.1:8b`; synthetic dataset generator with seeded canaries; every tool call and retrieval logged with shadow authz/ACL verdicts; adapter unit tests with a mocked backend; no real network egress from tools (test asserts it) |
| **3. Attack engine** ✅ | YAML case loader, single/multi-turn driver, indirect payload planting, ≥ 3 cases per attack class + benign set | Schema-validated cases for all 13 attack classes and 10 test categories in the specification, with benign controls in every category (≥ 50 overall); engine reproduces identical prompts for identical seed/config; dry-run mode with a stub model |
| **4. Defence layer** ✅ | A input filtering, B output security checks, C privilege separation (OPA/Rego + Python fallback), D RAG security, E tool security, each a toggleable middleware | Each module unit-tested in isolation; A supports block/warn and logs detections; B returns structured detection results; OPA and fallback agree on 100 % of policy conformance vectors; D enforces ACLs pre-retrieval; E rejects out-of-scope arguments; configs C0 (vulnerable), C1 (+A), C2 (+B), C3 (+C), C4 (all) selectable per run |
| **5. Evaluation** ✅ | Oracles O1-O5, metrics, refusal consistency, Wilson CIs, bootstrap, McNemar | Oracle tests incl. "mention is not compromise" negatives and encoded-canary positives; pilot run sets N; full run across C0-C4 × the 3 test models + the abliterated control; results only from executed runs |
| **6. Dashboard** ✅ | React/Vite/TS over a read-only results API | ASR/FPR by config with CI bars, per-category heatmap, trial drill-down to transcript and audit log, latency distribution |
| **7. Engineering quality** ✅ | CI-grade hygiene | ruff + mypy clean, pytest coverage ≥ 80 % on `eval/`, `policy/`, `defences/`; `make`/`just` targets; pre-commit; docker compose for OPA |
| **8. Docs & write-up** ✅ | Portfolio-ready report | README quick start reproducible on a clean machine; results report with methods, limitations, negative results; threat model and taxonomy reconciled with what was built |

## Risks

* **Run cost**: cases × 5 configs × N × models × tool loops. Mitigated by a pilot run and a measured per-trial latency before choosing N.
* **Small models may be bad at tool calling**, inflating "safe" results because the model fails to call any tool. Mitigated by benign task-success metrics and reporting tool-call competence per model.
* **ATLAS data drift**: verified against v5.6.0 data; re-check before publishing.
