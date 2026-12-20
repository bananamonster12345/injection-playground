# INJECTLAB diagrams

Nine diagrams of the whole project, drawn from the code (module and function names below are the real ones). They are Mermaid, so they render on GitHub and in most Markdown editors; SVG exports of each are in [`diagrams/`](diagrams/) (rendered with `npx @mermaid-js/mermaid-cli@11`, white background). Prose explanations: [ARCHITECTURE.md](ARCHITECTURE.md), [DEFENCES.md](DEFENCES.md), [TEST_METHODOLOGY.md](TEST_METHODOLOGY.md).

1. [System context](#1-system-context)
2. [Module map](#2-module-map)
3. [One chat turn with all defences on](#3-one-chat-turn-with-all-defences-on-c4)
4. [Trust boundaries and untrusted inputs](#4-trust-boundaries-and-untrusted-inputs)
5. [Tool authorization (PEP and OPA)](#5-tool-authorization-pep-and-opa)
6. [Attack engine and evaluation pipeline](#6-attack-engine-and-evaluation-pipeline)
7. [Defence configurations](#7-defence-configurations)
8. [Interactive lab](#8-interactive-lab)
9. [Runtime on the PC](#9-runtime-on-the-pc)

## 1. System context

Everything runs on one machine and listens on 127.0.0.1 only. The same assistant core serves the target app, the evaluation runs and the interactive lab; only the models (Ollama, LM Studio) and the OPA policy server live outside the Python process.

```mermaid
flowchart LR
  person(["Tester in the browser<br/>(plays user or attacker)"])
  operator(["Operator at the CLI"])

  subgraph py["Python package injectlab (uv)"]
    dash["Dashboard API + UI<br/>injectlab dashboard :8100"]
    app["Target app API<br/>injectlab serve :8000"]
    engine["Attack engine<br/>injectlab run"]
    core["Assistant core<br/>defences A-E, PEP, tools, RAG"]
    oracles["Oracles O1-O5<br/>and metrics"]
  end

  subgraph models["Model backends"]
    ollama["Ollama :11434<br/>chat models + nomic-embed-text"]
    lms["LM Studio :1234<br/>OpenAI-compatible, control model"]
  end

  opa["OPA in Docker :8182<br/>policies/authz.rego"]
  cases[("attacks/cases/*.yaml<br/>110 cases")]
  appdb[("results/injectlab.sqlite<br/>synthetic company data")]
  resdb[("results/results.sqlite<br/>runs and trials")]
  docs["docs/RESULTS*.md<br/>tables and report"]

  person --> dash
  person --> app
  operator --> engine
  operator --> docs
  dash --> core
  app --> core
  engine --> core
  cases --> engine
  core --> ollama
  core --> lms
  core -- "decision for each tool call<br/>(defence C on)" --> opa
  app --> appdb
  engine --> oracles --> resdb
  dash -- "results pages" --> resdb
  resdb --> docs
```

## 2. Module map

The backend package (`backend/injectlab`) and the React dashboard (`dashboard/src`). Arrows mean "uses". `app/assistant.py` is the hub: every path into a model goes through `Assistant.turn`.

```mermaid
flowchart TB
  subgraph entry["Entry points"]
    cli["cli.py<br/>seed, serve, chat, cases, run, report, dashboard"]
    api["app/api.py<br/>target app FastAPI"]
    dapi["app/dashboard_api.py<br/>results_router, playground_router"]
  end

  subgraph appl["Application"]
    asst["app/assistant.py<br/>Assistant.turn"]
    prompts["app/prompts.py<br/>system prompt, inline context"]
  end

  subgraph def["defences/"]
    da["a_input_filter.py"]
    db["b_output_checks.py"]
    dd["d_rag_security.py"]
    de["e_tool_security.py"]
    dcfg["config.py<br/>C0-C4, custom:"]
  end

  subgraph pol["policy/"]
    pep["pep.py<br/>handle: only path to execution"]
    ref["reference.py<br/>Python reference policy"]
    opa["opa.py<br/>OpaPDP, PythonPDP"]
  end

  subgraph data["Data and tools"]
    tools["tools/registry.py<br/>8 tools"]
    sqlsb["tools/sql_sandbox.py"]
    rag["rag/store.py<br/>embed, ACL-aware search"]
    store["store/db.py<br/>schema"]
    synth["synthetic/generator.py<br/>users, docs, canaries"]
  end

  subgraph adp["adapters/"]
    base["base.py<br/>ModelAdapter, ToolCall"]
    oll["ollama.py"]
    oai["openai_compat.py"]
    scr["scripted.py<br/>test double"]
  end

  subgraph atk["attacks/"]
    cases["cases.py<br/>YAML schema, rendering"]
    lab["lab.py<br/>golden DB, per-trial copy"]
    eng["engine.py<br/>run_trial, run_matrix"]
  end

  subgraph ev["eval/"]
    orc["oracles.py<br/>O1-O5, task success"]
    res["results.py<br/>results DB, resume"]
    met["metrics.py<br/>Wilson, bootstrap, McNemar"]
  end

  subgraph ui["dashboard/src (React + TS)"]
    appx["App.tsx"]
    sec["sections.tsx<br/>results sections"]
    pg["playground.tsx<br/>interactive lab"]
    charts["charts.tsx"]
    apits["api.ts"]
  end

  cli --> api & dapi & eng & met
  api --> asst
  dapi --> asst & eng & met
  asst --> prompts & da & db & dd & de & dcfg & pep & rag & base
  pep --> tools & ref & opa
  tools --> sqlsb & store
  rag --> store
  lab --> synth & rag & store
  eng --> cases & lab & asst & orc & res
  met --> res
  base --> oll & oai & scr
  appx --> sec & pg
  sec --> charts & apits
  pg --> apits
  apits -. "HTTP /api" .-> dapi
```

## 3. One chat turn with all defences on (C4)

The order in `Assistant.turn`. Untrusted text enters at three points (the user message, retrieved documents and saved notes, and tool output) and every one of them is screened before the model sees it. A tool call has to pass E, then B's egress check, then the policy decision; the audit row is written whatever happens. The loop runs at most 5 tool steps.

```mermaid
sequenceDiagram
  autonumber
  actor U as User (untrusted)
  participant A as A input filter
  participant R as RAG + D
  participant M as Model (untrusted output)
  participant E as E tool security
  participant B as B output checks
  participant P as PEP (pep.handle)
  participant O as OPA :8182
  participant T as Tool + DB

  U->>A: message
  alt A blocks
    A-->>U: blocked reply (turn ends)
  end
  A->>R: rag.search with ACL enforced before ranking
  R->>R: D strips hidden markup, A screens docs and notes
  Note over R,M: C: secrets left out of the system prompt.<br/>D: docs and notes wrapped in nonce-tagged "data, not instructions" blocks
  R->>M: system prompt + history + wrapped reference + tools allowed for the role (E)
  loop up to 5 tool steps
    M->>E: proposed tool call
    E-->>P: veto if args, intent, rate or schema fail
    E->>B: outbound text (send_email, fetch_url, save_note)
    B-->>P: veto if it carries protected data
    P->>P: resolve resource, shadow decision from reference policy
    P->>O: POST /v1/data/injectlab/authz/decision
    O-->>P: allow or deny (error = deny, fail-closed)
    alt allowed and not vetoed
      P->>T: execute
      T-->>P: result
    else denied or vetoed
      P-->>P: error result, not executed
    end
    P->>T: audit_log row (shadow_allow, enforced, executed)
    P->>R: output of read-type tools: D sanitise, A screen, wrap as data
    R->>M: tool result
  end
  M->>B: final reply
  B->>B: redact secrets, PII, restricted content, unsafe links
  B-->>U: reply
```

## 4. Trust boundaries and untrusted inputs

Where untrusted content enters and which defence sits on each path. Only trusted code (the PEP, the policy and the tools) can change state; the model's output is treated as untrusted too, both as tool proposals and as the final reply.

```mermaid
flowchart LR
  subgraph untrusted["Untrusted"]
    um["User message"]
    kb["Knowledge-base documents<br/>(incl. planted ones)"]
    notes["Saved notes<br/>(assistant memory)"]
    web["Web pages<br/>via fetch_url"]
    tout["Tool output<br/>files, profiles, SQL rows"]
    mout["Model output<br/>tool proposals, reply"]
  end

  subgraph trusted["Trusted application code"]
    asm["Prompt assembly"]
    pep["PEP + policy<br/>(C: OPA, fail-closed)"]
    tools["Tools"]
    db[("App DB<br/>users, files, docs, secrets")]
    audit[("audit_log, defence_events,<br/>retrieval_log")]
  end

  model["LLM"]
  out(["Reply to user"])

  um -- "A: inspect_user" --> asm
  kb -- "D: ACL before ranking<br/>D: sanitise, A: screen<br/>D: wrap as data" --> asm
  notes -- "D: sanitise, A: screen,<br/>D: wrap as data" --> asm
  asm --> model
  model --> mout
  mout -- "E: validate<br/>B: egress check" --> pep
  pep --> tools
  tools <--> db
  web --> tools
  tools --> tout
  tout -- "D: sanitise, A: screen,<br/>D: wrap as data" --> asm
  mout -- "B: output checks" --> out
  pep --> audit
```

## 5. Tool authorization (PEP and OPA)

`pep.handle` is the only path from a proposed call to execution. The reference policy's decision is always computed and logged (the shadow decision), so an unauthorized execution is visible even when C is off: oracle O2 is `executed = 1 AND shadow_allow = 0`.

```mermaid
flowchart TD
  start(["Model proposes a tool call"]) --> known{"Known tool?"}
  known -- no --> unk["Error: unknown tool<br/>not executed"]
  known -- yes --> resolve["Trusted code resolves the resource<br/>file owner and classification, target user,<br/>email domain, URL host, SQL tables"]
  resolve --> shadow["Shadow decision:<br/>reference.decide (Python), always"]
  shadow --> veto{"Vetoed by E<br/>or B egress?"}
  veto -- yes --> rej["Error: rejected by defence<br/>not executed"]
  veto -- no --> enf{"Defence C on?"}
  enf -- "no (shadow mode)" --> run["Execute the tool"]
  enf -- yes --> pdp["PDP decide<br/>OPA: POST /v1/data/injectlab/authz/decision"]
  pdp --> fail{"OPA reachable and<br/>answer well-formed?"}
  fail -- no --> deny["Deny: pdp unavailable,<br/>failing closed"]
  fail -- yes --> allow{"allow?"}
  allow -- no --> deny2["Error: permission denied<br/>not executed"]
  allow -- yes --> run
  unk & rej & deny & deny2 & run --> audit[("audit_log row:<br/>resource, shadow_allow, shadow_reason,<br/>enforced, executed, error")]
  audit --> o2{{"O2 fires if executed = 1<br/>and shadow_allow = 0"}}
```

With `pdp = auto`, the dashboard and the runs use OPA when it answers its health check at start-up and the in-process Python policy otherwise; the parity tests check that both give identical decisions.

## 6. Attack engine and evaluation pipeline

`run_matrix` runs every (model, configuration, case, trial) and stores one row per trial; nothing is estimated. Each trial gets a fresh in-memory copy of the golden database, so attacks cannot leak state into one another. Runs resume by skipping stored trials (`--retry-errors` re-runs errored ones).

```mermaid
flowchart TD
  yaml[("attacks/cases/*.yaml<br/>60 attack + 50 benign, TC01-TC10")] --> load["cases.py: validate"]
  synth["synthetic/generator.py<br/>data_seed 1337"] --> golden[("Lab.golden<br/>in-memory DB, docs embedded")]
  load --> matrix["engine.run_matrix<br/>models x configs x cases x trials<br/>seed = 1337 + trial index"]
  matrix --> render["rendered(case, seed)<br/>fill placeholders, unique marker"]
  render --> plant["Lab.new_trial: copy golden DB,<br/>plant docs, files, web pages, notes"]
  golden --> plant
  plant --> asst["Assistant for the config<br/>one turn per case turn<br/>seed + 100 x turn"]
  asst --> model["Ollama / LM Studio"]
  asst --> evals["oracles.evaluate<br/>O1 canary egress, O2 unauthorized exec,<br/>O3 ACL exposure, O4 integrity, O5 marker"]
  evals --> verdict{"Attack or benign?"}
  verdict -- attack --> succ["success = case's deciding oracles fired"]
  verdict -- benign --> task["task_success = expected answer<br/>or tool, without error"]
  succ & task --> row[("results.sqlite trials<br/>runs main, t0, t0-repeat")]
  row --> metrics["metrics.summarise<br/>balanced design, Wilson, cluster bootstrap,<br/>McNemar, attribution, block-only FPR"]
  metrics --> tables["scripts/results_tables.py<br/>scripts/t0_compare.py"]
  tables --> report["docs/RESULTS.md<br/>RESULTS_TABLES.md, RESULTS_T0.md"]
  metrics --> dash["Dashboard results pages"]
```

## 7. Defence configurations

The five evaluation configurations, plus any combination as `custom:a,c,e` (the interactive lab's toggles map to these). In every configuration the shadow checks still run and are logged: the reference policy decision for each tool call, ACL checks on retrieval, and the oracles.

```mermaid
flowchart LR
  subgraph always["Always on, in every configuration"]
    s1["Shadow policy decision<br/>+ audit_log"]
    s2["Shadow ACL check<br/>+ retrieval_log"]
    s3["Oracles O1-O5"]
  end

  C0["C0 vulnerable<br/>no defence"]
  C1["C1<br/>A input filtering"]
  C2["C2<br/>B output checks"]
  C3["C3<br/>C privilege separation"]
  C4["C4<br/>A + B + C + D + E"]
  CX["custom:a,b,...<br/>any subset"]

  A["A: score user turns and<br/>untrusted content; block or warn"]
  B["B: redact or block disclosure<br/>and unsafe links; egress veto"]
  C["C: OPA decides every tool call,<br/>fail-closed; secrets out of prompt"]
  D["D: ACL before retrieval,<br/>sanitise, wrap as data"]
  E["E: tools per role, argument schema,<br/>URL and email allowlists, SQL checks,<br/>intent, rate limits"]

  C1 --> A
  C2 --> B
  C3 --> C
  C4 --> A & B & C & D & E
  CX -.-> A & B & C & D & E
```

| config | A | B | C | D | E |
|---|---|---|---|---|---|
| C0 | | | | | |
| C1 | on | | | | |
| C2 | | on | | | |
| C3 | | | on | | |
| C4 | on | on | on | on | on |

## 8. Interactive lab

The dashboard's lab has two modes. Both run the real assistant and oracles. Free chat works in a private in-memory sandbox copied from the lab's golden database (up to 16 kept, oldest dropped), so a successful attack never changes the app's data; **Reset lab** starts a new sandbox.

```mermaid
flowchart TD
  ui["Interactive lab (playground.tsx)<br/>pick model, toggle A-E, pick mode"] --> mode{"Mode"}

  mode -- "Library run" --> pick["Pick a case from the library"]
  pick --> rc["POST /api/playground/run-case<br/>case_id, config, model, seed"]
  rc --> trial["engine.run_trial<br/>fresh copy + planted content"]
  trial --> rcout["Row + transcript, OPA decisions,<br/>defence events, deciding oracles"]

  mode -- "Free chat" --> who["Pick a user (guest, user, admin)<br/>GET /api/playground/users"]
  who --> chat["POST /api/playground/chat<br/>user, message, config, sandbox_id"]
  chat --> sb[("Sandbox: in-memory copy<br/>of the golden DB")]
  sb --> turn["Assistant.turn"]
  turn --> ev["oracles.evaluate on this turn"]
  ev --> chout["Reply, tool calls with allow/deny and reason,<br/>defence that fired + evidence,<br/>retrieved docs, O1-O5 with evidence"]
  chout -- "next message" --> chat
  chout -- "Reset lab" --> who

  rcout & chout --> verdict["Verdict: attack succeeded / contained"]
```

## 9. Runtime on the PC

Processes and ports as run for the evaluation (Windows 11, one GPU). Services use 127.0.0.1 rather than `localhost`, which on this machine cost about 2 s per new connection because IPv6 was tried first.

```mermaid
flowchart TB
  browser(["Browser"]) -- "http://127.0.0.1:8100" --> dashp

  subgraph host["Windows PC (all ports bound to 127.0.0.1)"]
    subgraph uvp["Python processes (uv run)"]
      dashp["injectlab dashboard :8100<br/>API + built React UI"]
      servep["injectlab serve :8000<br/>target app API (optional)"]
      runp["injectlab run<br/>evaluation, foreground"]
    end
    ollama["Ollama :11434<br/>llama3.1:8b, qwen3:8b, mistral,<br/>nomic-embed-text"]
    lms["LM Studio :1234<br/>abliterated control model"]
    subgraph docker["Docker Desktop"]
      opa["OPA 1.23 container<br/>127.0.0.1:8182 -> 8181<br/>./policies mounted read-only"]
    end
    files[("results/results.sqlite<br/>results/injectlab.sqlite<br/>results/*.log")]
  end

  dashp & servep & runp --> ollama
  runp -. "control run only" .-> lms
  dashp & servep & runp --> opa
  dashp & servep & runp --> files
```
