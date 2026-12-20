# Tech Stack (proposed)

Each choice is justified against what is actually installed (see [RUNTIME_INSPECTION.md](RUNTIME_INSPECTION.md)).

| Layer | Choice | Why | Installed? |
|---|---|---|---|
| Language (backend) | **Python 3.13** (code kept 3.11-compatible) | 3.13.7 is the only interpreter on the machine; the LLM/security tooling ecosystem is Python-first | ✓ 3.13.7 |
| Env / deps | **uv** + `pyproject.toml` + lockfile | Fast, reproducible locks | ✓ 0.13.13 |
| API | **FastAPI** + Uvicorn | Async, typed, OpenAPI for the dashboard | install via uv |
| Schemas | **Pydantic v2** | Test-case schema validation, config, API models | install via uv |
| HTTP client | **httpx** | Async calls to Ollama / OpenAI-compatible APIs | install via uv |
| Primary LLM runtime | **Ollama 0.32.9** native `/api/chat` | Running now, supports `seed`, `temperature`, tool calling | ✓ |
| Secondary runtime | **OpenAI-compatible** (`/v1/chat/completions`) | LM Studio is installed (server off) and has extra models; same adapter also covers llama.cpp/vLLM | CLI ✓, server off |
| Chat models | `llama3.1:8b`, `qwen3:8b`, `mistral:latest` | All three report `tools` capability; three families allow cross-model comparison; each fits in 12 GB VRAM at Q4 | ✓ |
| Control model | `huihui-qwen3.5-9b-abliterated` via LM Studio (OpenAI-compatible server, turned on in Phase 2) | No-safety-training baseline chosen by the user; see [TEST_METHODOLOGY.md §3a](TEST_METHODOLOGY.md#3a-models). Tool-calling support to be confirmed when the server is running | ✓ (server off) |
| Embeddings | `nomic-embed-text` (768-d) via Ollama | Already pulled; small | ✓ |
| Vector search | **SQLite + NumPy brute-force cosine** | Corpus is small (hundreds of chunks); exact search is deterministic and needs no extra service. ACL filter is a SQL `WHERE` clause, so pre- vs post-filtering is explicit | stdlib + numpy |
| Policy engine | **OPA 1.23 in Docker** (`openpolicyagent/opa:1.23.0-static`), Rego v1 | Industry-standard PDP, already present as a local image; keeps authz outside the LLM and outside app code | ✓ image |
| Policy fallback | **Pure-Python PDP** implementing the same decision table | Runs where Docker is unavailable; a shared conformance test suite checks both give identical decisions on every test vector | – |
| Results store | **SQLite** | Single file, zero ops, easy to ship sample results with the repo | stdlib |
| Statistics | NumPy + SciPy (Wilson, bootstrap, McNemar) | Standard, auditable | install via uv |
| Tests | **pytest**, pytest-asyncio, hypothesis (for normalisation/oracle fuzzing) | | install via uv |
| Lint / type | ruff, mypy (strict on `eval/` and `policy/`) | | install via uv |
| Dashboard | **React + Vite + TypeScript**, Recharts or Vega-Lite | Node 24 + npm installed | ✓ Node 24.13 / npm 11.6 |
| Packaging | `docker compose` for OPA (+ optional app container); app runs natively for GPU access via Ollama | Docker 29.10 running | ✓ |

## Alternatives considered

* **Chroma / Qdrant** for vectors: more realistic, but add a service and approximate search noise. Revisit if the corpus grows past ~10k chunks.
* **Postgres** (image present): unnecessary for a single-user lab; SQLite keeps results portable.
* **LLM-as-judge** for success: rejected as the primary oracle (non-deterministic, itself injectable). May be added only as a secondary, clearly labelled signal.
* **Cedar** as policy language: viable, but OPA is already available locally and Rego is more widely recognised.
