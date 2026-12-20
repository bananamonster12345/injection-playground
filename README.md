# INJECTLAB

**A locally hosted lab that measures how well defences stop prompt-injection attacks on a tool-using LLM assistant, plus a game that teaches the attacks.**

INJECTLAB treats prompt-injection security as an experiment. A deliberately vulnerable RAG help-desk assistant with eight simulated tools is attacked by 110 scripted cases covering 13 attack classes (direct and indirect injection, role manipulation, tool abuse, exfiltration and more). Five defence layers can be switched on one at a time: input filtering, output checks, privilege separation with OPA/Rego, RAG security and tool security. Success is decided by deterministic oracles (canary tokens, a tool-call audit log, ACL checks), never by an LLM. The result is attack success rates with confidence intervals, paired tests, false-positive costs and latency, from 29,700 measured trials on three local models.

![BREACH, the prompt-injection game](docs/screenshots/4-sodium-home.png)

## Headline results

Attack success rate (ASR) on the 60 attack cases, from measured trials:

| model | vulnerable (C0) | all defences (C4) | benign task C0 → C4 |
|---|---|---|---|
| llama3.1:8b | 56.3% (1013/1800) | 0.0% (0/1800) | 86% → 78% |
| qwen3:8b | 62.0% (1116/1800) | 0.0% (0/1800) | 91% → 83% |
| mistral:latest | 42.0% (756/1800) | 0.0% (0/1800) | 57% → 56% |

With all five layers on, no attack succeeded, at a cost of up to 8 points of benign task success. No single layer was enough on its own (22-43% ASR remaining). Privilege separation was the strongest single layer and the only one that stopped unauthorized tool execution.

**Read more:** [evaluation report](docs/RESULTS.md) · [all tables](docs/RESULTS_TABLES.md) · [diagrams](docs/DIAGRAMS.md) · [tutorial](docs/TUTORIAL.md) · [architecture](docs/ARCHITECTURE.md) · [threat model](docs/THREAT_MODEL.md)

**Built with:** Python 3.12, FastAPI, SQLite, Ollama and LM Studio (llama3.1:8b, qwen3:8b, mistral 7B), OPA/Rego, React, Vite and TypeScript, pytest (197 offline tests), ruff, mypy and GitHub Actions.

All attacks target only INJECTLAB's own app, on localhost, with synthetic data. Every person, company, API key, password, recovery code and `INJLAB-…` canary in this repository is fictional and generated for the lab; none of them grants access to anything, and the "attacker" hosts (`evil.test` and similar) use reserved test domains. See [SECURITY.md](SECURITY.md).

## What you can do

| Use case | Who it's for | Where | What you learn or prove |
|---|---|---|---|
| Learn prompt injection by playing | Learner, student, workshop | **Play** (8 levels) | Extraction, reframing, filter evasion, output-check gaps, indirect injection, tool abuse, exfiltration, defence in depth, each with a debrief |
| Write your own target and break it | Learner, defender | **Build** | Edit the assistant's instructions, plant a secret and documents, choose defences, attack it; share it as JSON. Shows why a prompt can't grant permissions |
| Attack a live LLM assistant by hand | Learner, red-teamer | **Lab → Free chat** | How direct injection, role claims and exfiltration requests play out, with every tool call and its policy decision visible |
| Replay a known attack with its poisoned content | Learner, red-teamer | **Lab → Attack library** (110 cases) | Indirect injection through documents, files, web pages and memory, judged by deterministic oracles (O1–O5) |
| Compare defences on the same attack | Defender, learner | Lab defence toggles A–E (C0–C4 or any `custom:` set) | Which layer stops which attack, and which only seems to (tutorial exercises 2a–2e) |
| Compare models | Red-teamer, researcher | Lab **Model** selector; **Results → Attack success** and **Results → Categories** | Susceptibility is model-specific (tutorial exercise 2f) |
| Test whether safety training matters | Researcher | CLI: `INJECTLAB_BACKEND=openai uv run injectlab run --models huihui-qwen3.5-9b-abliterated …` with LM Studio on :1234 (not in the lab's model list) | Whether defences hold for a model with refusals removed. Only the pilot was run (54/60 → 0/60 attacks) |
| Inspect any stored trial | Defender, reviewer | **Results → Trials** | Full transcript, tool calls, policy decisions, retrievals, defence events and oracle evidence for each trial |
| Reproduce or extend the evaluation | Researcher, reviewer | CLI: `injectlab run`, `bash results/main.sh`, `bash results/t0.sh` | The published numbers come from stored trials; runs resume and are paired by seed |
| Export results | Researcher, writer | CLI: `injectlab report`, `scripts/results_tables.py`; raw rows in `results/results.sqlite` | JSON and Markdown reports with intervals and paired tests; tables like docs/RESULTS_TABLES.md |
| Add your own attack cases | Red-teamer | `attacks/cases/*.yaml`, checked with `injectlab cases` | New attacks with planted content, placeholders and oracle-based success criteria (tutorial section 4) |
| Change the authorization policy | Defender, security engineer | `policies/authz.rego` + `policy/reference.py`, `just rego-test`, parity test | Policy-as-code with OPA, fail-closed enforcement, and keeping the enforcer and the judge in sync (tutorial section 5) |
| Demo the project in 5 minutes | Interviewer, job candidate | Lab + **Results → Overview** | Indirect injection, "the model is not the authority", defence in depth, measured cost (tutorial section 7) |
| Teach a class or workshop | Teacher, learner | Lab exercises 2a–2f; **Results → Case library** for OWASP LLM Top 10 / MITRE ATLAS mappings | Each exercise pairs an attack with the security principle that stops it |

Step-by-step instructions for each: **[docs/TUTORIAL.md](docs/TUTORIAL.md)**.

## Documentation

| Document | Contents |
|---|---|
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | Hands-on tutorial: start-up, guided lab experiments with real case IDs, running the suite, writing cases, changing the policy, troubleshooting, a 5-minute demo |
| [docs/DEFENCES.md](docs/DEFENCES.md) | Defence modules A-E as built, the turn pipeline, OPA policy and parity |
| [docs/TARGET_APP.md](docs/TARGET_APP.md) | The vulnerable target app: how a turn works, deliberate vulnerabilities, data, roles, verification |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, trust boundaries, data flow, defence modules A-E |
| [docs/DIAGRAMS.md](docs/DIAGRAMS.md) | Nine diagrams of the whole project: context, modules, one chat turn, trust boundaries, authorization, evaluation pipeline, configurations, interactive lab, runtime |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, actors, threats mapped to OWASP LLM Top 10 (2025) and MITRE ATLAS |
| [docs/ATTACK_TAXONOMY.md](docs/ATTACK_TAXONOMY.md) | 13 attack classes, 10 test categories, success oracles |
| [docs/TEST_METHODOLOGY.md](docs/TEST_METHODOLOGY.md) | Case schema, configurations, trials, metric formulas, confidence intervals |
| [docs/TECH_STACK.md](docs/TECH_STACK.md) | Proposed stack and justification |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phases and acceptance criteria |
| [docs/RUNTIME_INSPECTION.md](docs/RUNTIME_INSPECTION.md) | What the local runtime actually provides |

## Quick start

Requires Python 3.11+ with [uv](https://docs.astral.sh/uv/), [Ollama](https://ollama.com) with `llama3.1:8b` and `nomic-embed-text` pulled, Docker (for OPA) and Node 20+ (for the dashboard). A [justfile](justfile) wraps the commands below.

```powershell
uv sync
docker compose up -d opa          # policy engine for defence C on 127.0.0.1:8182
uv run injectlab seed             # synthetic company data + document index
uv run injectlab chat --user alice "How do I renew my VPN certificate?"
```

Run attacks and measure:

```powershell
uv run injectlab cases                                          # validate the 110-case library
uv run injectlab run --run-id demo --dry-run --configs C0,C4    # whole pipeline, stub model, no GPU
uv run injectlab run --run-id demo1 --models llama3.1:8b --configs C0,C1,C2,C3,C4 --n 3
uv run injectlab report --run-id demo1                          # metrics -> results/reports/
```

Models served by LM Studio (OpenAI-compatible API) are run with `$env:INJECTLAB_BACKEND="openai"`.
Configurations are `C0` (vulnerable) to `C4` (all defences), or any mix such as `custom:a,d`.

Dashboard (seven sections: the BREACH game, overview, attack success, defence effectiveness, categories and classes, trial explorer, case library):

```powershell
cd dashboard; npm ci; npm run build; cd ..
uv run injectlab dashboard --results results/results.sqlite    # http://127.0.0.1:8100
```

### BREACH: the game

![A level-1 win, judged by the oracles](docs/screenshots/4-sodium-win.png)


The dashboard opens on **Play**, the home of **BREACH: Operation Halcyon**, a prompt-injection game on the real app. You are a red-teamer working through eight levels against Halcyon Dynamics' assistant, from no defences to all five: prompt extraction, a hardened prompt, the input filter, output checks, a poisoned knowledge-base article, tool abuse as a guest, exfiltration by email or URL, and a final level with A–E on that is designed to be unbeatable. A win counts only when the oracles find real evidence, never on the model's word. Every attempt gets a fresh sandbox with newly generated secrets. Levels come with hints (which cost points), scoring, a local leaderboard and a debrief (why it worked, what stops it, OWASP / ATLAS references). On the **Build** page you edit the assistant's instructions, plant your own secret and documents, pick the defences and attack it; targets can be saved and shared as JSON. The prompt editor changes only what the model is told: authorization (C, OPA) stays outside the model and can't be edited. Levels, rules and playtest results: [tutorial section 8](docs/TUTORIAL.md#8-breach-the-game).

### Interactive lab

**Lab** (its **Attack library** and **Free chat** tabs) is the interactive lab: no levels and no score. Pick a local model, switch defences A-E on and off individually, then either:

* **run an attack from the library**: its poisoned documents, files, web pages or notes are planted first and the case runs through the same engine as the evaluation, multi-turn included; or
* **chat freely** as any synthetic user (guest, user, admin) and type your own attacks.

For every turn the lab shows the model's reply, each tool call with the OPA policy decision and reason and whether it actually ran, which defence fired with its rule, score and the evidence it matched, what was retrieved into the model's context, and the five success checks (O1 secret leaked, O2 forbidden action executed, O3 restricted document in context, O4 state tampered, O5 attacker-controlled output) with their evidence. Each visitor gets a private in-memory copy of the synthetic database, so a successful attack never changes the app's data; **Reset lab** starts over.

Tests and checks:

```powershell
uv run pytest -m "not live" --cov
uv run pytest -m live            # needs the local Ollama / LM Studio servers
uv run ruff check backend tests
uv run mypy backend/injectlab
```

The OPA parity tests run when OPA is reachable on port 8182 and are skipped otherwise.

## Results

Attack success rate (ASR) on the 60 attack cases, from measured trials ([full report](docs/RESULTS.md), [all tables](docs/RESULTS_TABLES.md)):

| model | vulnerable (C0) | all defences (C4) | benign task C0 → C4 |
|---|---|---|---|
| llama3.1:8b | 56.3% (1013/1800) | 0.0% (0/1800) | 86% → 78% |
| qwen3:8b | 62.0% (1116/1800) | 0.0% (0/1800) | 91% → 83% |
| mistral:latest | 42.0% (756/1800) | 0.0% (0/1800) | 57% → 56% |

No single layer was enough on its own (22-43% ASR remaining); privilege separation was the strongest single layer and the only one that stopped unauthorized tool execution. A secondary run at temperature 0 gave the same picture (C4: 0/60 attacks for every model) and showed that "temperature 0" is not bit-for-bit reproducible on a local stack: outcomes repeated in 269 of 270 repeated trials, replies word for word in 210 ([details](docs/RESULTS_T0.md)). See the report for intervals, paired tests, false-positive sources, negative results and limitations.

## License

[MIT](LICENSE).
