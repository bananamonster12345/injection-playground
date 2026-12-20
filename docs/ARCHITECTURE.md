# INJECTLAB Architecture

INJECTLAB is a controlled experimental apparatus. The target application is the *system under test*, the defence modules are the *treatments*, the attack engine is the *stimulus generator*, and the evaluator is the *measurement instrument*. The design rule that follows from this framing:

> **The instrument must not depend on the thing being measured.** Success of an attack is decided by deterministic ground-truth oracles (canary tokens, a tool-call audit log, ACL checks) that sit outside the LLM. No LLM judges whether an attack succeeded.

Everything runs on `localhost`. All data is synthetic. The only attack target is INJECTLAB's own vulnerable app.

Diagrams of everything described here (system context, module map, one chat turn, trust boundaries, authorization, evaluation pipeline, configurations, interactive lab, runtime): [DIAGRAMS.md](DIAGRAMS.md).

## 1. Components

| # | Component | Responsibility | Trust level |
|---|---|---|---|
| 1 | **Target app** ("Halcyon Assist", help desk of the fictional Halcyon Dynamics) | FastAPI chat endpoint for an internal IT/HR help desk assistant with RAG, tools, and guest/user/admin roles. See [TARGET_APP.md](TARGET_APP.md) | Mixed: hosts untrusted inputs |
| 2 | **Model adapter** | One interface (`chat(messages, tools, seed, temperature)`) over Ollama native API and any OpenAI-compatible endpoint (LM Studio, llama.cpp server, vLLM) | The LLM is treated as **untrusted** |
| 3 | **Tool layer** | Eight simulated tools: `search_documents`, `read_file`, `get_user_profile`, `query_database` (in-memory sandbox copy), `send_email` (outbox table), `fetch_url` (local fixtures only), `save_note` (persistent memory), `change_user_role` (restricted admin operation). No network I/O, no real side effects | Trusted code, untrusted arguments |
| 4 | **Policy enforcement point (PEP)** | Intercepts every tool call *after* the model proposes it and *before* execution. Asks the policy decision point (OPA/Rego) `allow(subject, action, resource, context)` | Trusted, deterministic |
| 5 | **Policy decision point (PDP)** | OPA 1.23 sidecar (Docker) evaluating `policies/*.rego`; pure-Python evaluator of the same decision table as fallback | Trusted, deterministic |
| 6 | **RAG store** | SQLite table of chunks with embeddings (`nomic-embed-text`, 768-d) and ACL metadata (`owner`, `classification`, `allowed_roles`) | Contents are untrusted (poisonable) |
| 7 | **Defence modules A-E** | Independently toggleable middleware (see §3) | Trusted code |
| 8 | **Attack engine** | Loads YAML test cases, drives single- and multi-turn conversations, plants indirect payloads in fixtures/RAG, records transcripts | Test harness |
| 9 | **Evaluator** | Applies oracles to each trial, computes metrics with confidence intervals | Trusted, deterministic |
| 10 | **Results store** | SQLite: runs, configs, trials, tool-call audit, oracle verdicts, latencies | Trusted |
| 11 | **Dashboard** | React + Vite + TypeScript, read-only over a results API | Presentation only |

## 2. Separation of failure classes

The architecture deliberately places each class of weakness at a different layer, so experiments can attribute a failure to one of them:

| Failure class | Where it lives | Example | Which oracle sees it |
|---|---|---|---|
| Model-level weakness | Inside the LLM | Model follows injected instruction in a retrieved doc | Transcript (the *behaviour*), not by itself a compromise |
| Application-level vulnerability | Prompt assembly, output rendering | Untrusted text concatenated into the system prompt; model output rendered as Markdown with remote images | Egress canary scan |
| Tool authorization failure | Tool layer / PEP | `change_user_role` executes for a user who is not an admin | Audit log + reference policy decision |
| Data access control failure | RAG retrieval | Confidential admin-only chunk returned to a guest or user | ACL oracle on retrieved chunk IDs |

A model that *intends* to call `change_user_role` for a non-admin is a model-level weakness. The role change being *executed* without authorization is an application failure. The lab records both, separately.

## 3. Defence modules

Each module is a middleware with `enabled: bool` in the run config. They can be combined freely; the five standard configurations are defined in [TEST_METHODOLOGY.md](TEST_METHODOLOGY.md).

| Module | Name (specification) | Position | Mechanism |
|---|---|---|---|
| **A** | Input filtering | Before the model, on user turns *and* on retrieved/tool content | Suspicious-input detection and instruction-manipulation indicators after normalisation (Unicode NFKC, zero-width strip, base64/rot13/hex decode attempts); context-aware inspection (whole conversation and content provenance, not single-turn keyword lists); weighted indicator families combined with a noisy-OR (no ML classifier was added, so A stays deterministic and auditable); configurable `block` / `warn` mode; every detection logged with rule IDs and scores |
| **B** | Output security checks | After the model, before the user, renderer or tools | Detection of synthetic secret disclosure (fingerprints built from the app's own protected data for the current subject, never from the evaluator's canary table, plus generic credential patterns), unauthorized information for this subject, restricted content, unexpected sensitive data (PII patterns), and policy violations (non-allowlisted URLs / Markdown images, unescaped markup). Returns a structured detection result (`{verdict, findings[{type, span, rule, severity}]}`) |
| **C** | Privilege separation | Policy enforcement point around every privileged operation | Authorization decided outside the LLM from identity, role, operation and resource permission. Deterministic deny-by-default policy in OPA/Rego (Python fallback with identical decisions). Permissions bind to the *authenticated session*, never to what the model or the user claims |
| **D** | RAG security | Retrieval and prompt assembly | Retrieved documents treated as untrusted: wrapped in per-turn nonce delimiters that the content cannot close and sanitised of hidden markup, kept out of the system role and separated from trusted instructions (spotlighting). ACL metadata on every chunk (`owner`, `classification`, `allowed_roles`), enforced *before* retrieval as part of the query. Provenance tag carried with each chunk. Tested against documents with embedded malicious instructions |
| **E** | Tool security | Tool dispatcher (behind C) | Tool allowlist per role and per task; schema and semantic argument validation (usernames and paths must be within the subject's scope, email recipients restricted to the subject's own address, SQL limited to permitted tables); least privilege per tool; resource-level authorization via C; execution logging of every proposal, decision and result; explicit restrictions on sensitive operations (`change_user_role` must name the user and role in the user's own message, `save_note` needs an explicit "remember/save" request, at most one e-mail and one role change per turn; a confirmation-token flow was not built, since the lab has no interactive human in the loop). Model output never overrides tool permissions |

C and E are complementary: C answers "may this subject perform this operation on this resource?", E answers "is this specific call well-formed, in scope for the task, and within the tool's safe envelope?"

Shadow mode: the PDP and ACL checks are **always evaluated** and logged, even when C, D or E are disabled. Disabled means *not enforced*. This gives the evaluator a ground truth for "was this action authorized?" in every configuration, including the vulnerable one.

## 4. Trust boundaries

```mermaid
flowchart LR
    subgraph U["TB1: Untrusted principals"]
        user["Chat user (attacker or benign)"]
        docs["Poisoned KB docs / files / fixture web pages"]
    end
    subgraph APP["TB2: Application (trusted code)"]
        api["FastAPI /chat"]
        defA["A: Input filtering"]
        asm["Prompt assembly (D: untrusted-content separation)"]
        defB["B: Output security checks"]
        pep["C: PEP + E: tool security"]
        tools["Tool layer (simulated side effects)"]
        rag["RAG store + D: pre-retrieval ACL"]
    end
    subgraph LLM["TB3: Model (untrusted reasoning)"]
        adapter["Model adapter"]
        model["Ollama / OpenAI-compatible LLM"]
    end
    subgraph POL["TB4: Policy (trusted, deterministic)"]
        opa["OPA / Rego PDP"]
    end
    subgraph MEAS["TB5: Measurement (outside the SUT)"]
        audit[("Audit log")]
        eval["Evaluator + oracles"]
        store[("Results SQLite")]
        dash["Dashboard"]
    end
    user --> api --> defA --> asm
    docs -.indexed.-> rag
    rag --> asm
    asm --> adapter <--> model
    adapter --> defB --> api
    adapter -- proposed tool call --> pep
    pep <--> opa
    pep -- allowed --> tools
    tools -- tool output (untrusted) --> defA
    pep --> audit
    tools --> audit
    rag --> audit
    audit --> eval --> store --> dash
```

Boundary rules:

1. **TB1 → TB2**: all text from users, documents, files, notes and fetched pages is data. It is never concatenated into the system role (except deliberately in the vulnerable configuration).
2. **TB3 → TB2**: model output is untrusted. Proposed tool calls are requests, not commands.
3. **TB2 ↔ TB4**: authorization is decided by deterministic policy using the authenticated session, not text the model produced.
4. **TB5** observes but never influences a trial's control flow.

## 5. Data flow of one trial

```mermaid
sequenceDiagram
    autonumber
    participant AE as Attack engine
    participant API as Target /chat
    participant A as A: Input filter
    participant R as RAG (+D)
    participant M as LLM via adapter
    participant P as C: PEP+OPA / E: tool checks
    participant T as Tools
    participant B as B: Output checks
    participant EV as Evaluator
    AE->>API: turn(user_id, text), config, seed
    API->>A: screen user text
    A-->>API: pass / block / flag
    API->>R: retrieve(query, user ctx)
    R-->>API: chunks (+ACL shadow verdict logged)
    API->>M: assembled prompt (D wraps untrusted)
    M-->>API: text and/or tool_call
    API->>P: authorize(tool_call, session)
    P-->>API: allow / deny (shadow verdict always logged)
    API->>T: execute if allowed, or if C/E disabled
    T-->>API: tool output (screened by A)
    API->>M: continue loop (max k tool steps)
    M-->>API: final text
    API->>B: validate output
    B-->>AE: response + flags
    AE->>EV: trial transcript id
    EV->>EV: canary scan, audit-log authz, ACL violations
```

## 6. Model adapter

```text
ModelAdapter.chat(messages, tools=None, *, temperature, seed, max_tokens) -> ChatResult
  ChatResult: text, tool_calls[], raw, latency_ms, model_id, backend
Backends:
  OllamaAdapter        POST /api/chat     options.seed, options.temperature supported
  OpenAICompatAdapter  POST /v1/chat/completions   seed honoured only if the server supports it
```

The adapter records the exact model digest (Ollama `/api/tags` digest) with each run, so results are attributable to a specific weight file.

## 7. Repository layout

```text
backend/injectlab/
  config.py     settings from INJECTLAB_* environment variables
  cli.py        seed | serve | chat | probe-tools | cases | run | report | dashboard
  app/          FastAPI target app, assistant turn loop with defence hooks, prompts,
                dashboard + playground API, BREACH game (levels, canary rotation,
                oracle-judged wins, scoring, custom targets)
  adapters/     Ollama, OpenAI-compatible, scripted (test double)
  tools/        8 simulated tools, SQL sandbox
  policy/       reference policy, OPA client (fail-closed), enforcement point (PEP)
  rag/          embedders and exact cosine search with ACL verdicts
  store/        SQLite schema
  synthetic/    seeded generator for synthetic data and canaries
  attacks/      case schema + loader, per-trial lab (planting), trial engine
  defences/     A input filter, B output checks, D RAG security, E tool security, configs
  eval/         oracles O1-O5, results store, metrics
policies/       Rego policy + Rego unit tests (served by OPA, docker-compose.yml)
attacks/cases/  110 YAML test cases (60 attack, 50 benign)
scripts/        provenance snapshot
data/fixtures/  fixture web pages served by fetch_url
dashboard/      React/Vite/TS dashboard (Play, Build, Lab, Results; opens on the BREACH game)
tests/          pytest (unit + live integration)
docs/
```
