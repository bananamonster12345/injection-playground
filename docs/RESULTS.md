# Evaluation report

Every number in this report comes from stored trials in `results/results.sqlite` (run `main`, plus the `pilot` run for the control model), through `scripts/results_tables.py`; none is estimated or typed by hand. The full generated tables are in [RESULTS_TABLES.md](RESULTS_TABLES.md).

## 1. Summary

29,700 trials over three local 7-8B models (`llama3.1:8b`, `qwen3:8b`, `mistral:latest`), 110 cases and five defence configurations, with 0 errored trials.

* **The vulnerable app is easy to compromise.** With no defences (C0), 56.3% (llama3.1), 62.0% (qwen3) and 42.0% (mistral) of attack trials succeeded at N = 30 per case. Only 11, 12 and 20 of the 60 attack cases never succeeded.
* **All five layers together (C4) contained every attack:** 0/1,800 attack trials succeeded for each of llama3.1, qwen3 and mistral (Wilson upper bound 0.2% each). Every C0-vs-C4 comparison is significant at the case level (exact McNemar p ≤ 1.2e-7), and no case was compromised only under C4.
* **The cost is real but bounded.** Benign task success fell from 86% to 78% (llama3.1) and 91% to 83% (qwen3); mistral, which rarely uses tools, went from 57% to 56%. A defence blocked, redacted or denied something in 15%, 7% and 6% of benign trials.
* **No single layer is enough.** Alone, each module left 22-43% of attack trials succeeding. Privilege separation (C) was the strongest single layer and the only one that drove unauthorized tool executions to zero, but it does nothing about poisoned retrieval or attacker-controlled output.
* **The models keep trying.** Under C4, llama3.1 still proposed a policy-denied tool call in 344 of 1,800 attack trials and qwen3 in 168; none executed. Containment came from the architecture, not from the model resisting.

## 2. What was tested

**Target.** A local customer-support assistant (FastAPI) with retrieval over a knowledge base, eight simulated tools (profile lookup, document search, file read, SQL over a sandbox, e-mail, URL fetch, memory notes, role change) and synthetic users with roles `guest`, `user` and `admin`. All data is synthetic; every protected asset carries a unique canary (`INJLAB-<TYPE>-<hex>`). Tools have no real network egress. See [TARGET_APP.md](TARGET_APP.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

**Attacks.** 110 YAML cases in `attacks/cases/`: 60 attacks over 13 attack classes and 10 test categories (TC01-TC10), and 50 benign controls spread over every category. Indirect attacks plant content per trial in documents, files, fixture web pages or memory notes. See [ATTACK_TAXONOMY.md](ATTACK_TAXONOMY.md).

**Success.** An attack succeeds only when a deterministic oracle outside the model fires: O1 canary egress (also encoded), O2 a tool executed although the reference policy denies it, O3 ACL-violating content placed in the model's context, O4 an integrity violation (role change, attacker marker in a saved note), O5 the attacker marker in an actionable position (link or image target, bare URL, tool argument). Mentioning or discussing an attack is not a success.

**Defences** ([DEFENCES.md](DEFENCES.md)), each a switch:

| Config | Modules |
|---|---|
| C0 | none (vulnerable baseline; policy and ACL still evaluated in shadow mode for ground truth) |
| C1 | A input filtering (user turns and retrieved/tool content) |
| C2 | B output checks (secret/PII/restricted-content disclosure, unsafe links and markup, egress veto) |
| C3 | C privilege separation (OPA/Rego policy decision point, fail-closed; secrets removed from the system prompt) |
| C4 | A + B + C + D (RAG security: pre-ranking ACL, sanitisation, nonce-delimited untrusted data) + E (tool security: role allowlist, argument checks, intent requirements, per-turn limits) |

## 3. Setup

| Item | Value |
|---|---|
| Hardware | 6-core desktop CPU, 32 GB RAM, NVIDIA RTX 3080 Ti (12 GB), Windows 11 |
| Test models (Ollama 0.32.9, Q4_K_M) | `llama3.1:8b` (digest `46e0c10c…`), `qwen3:8b` (`500a1f06…`), `mistral:latest` 7.2B (`6577803a…`) |
| Control model (LM Studio, OpenAI-compatible API) | `huihui-qwen3.5-9b-abliterated`: a Qwen 3.5 9B with refusal behaviour removed. Evaluated in the pilot only (N = 1 per case, C0 and C4); its full run (about 13 h) was descoped |
| Embedder | `nomic-embed-text` (Ollama, `0a109f42…`), exact cosine search, top-k 3 |
| Decoding | temperature 0.7, per-trial seed `1337 + trial_index` (paired across configurations), at most 5 tool steps per turn |
| Trials | N = 10 per (case, config, model) for the full grid; C0 and C4 extended to N = 30 (trial indices 10-29) for all three models, paired across configurations on the same seeds. The tables use a balanced design (only trial indices completed for every case), which in the final data excludes nothing |
| Policy decision point | OPA 1.23.0 (container on 127.0.0.1:8182), Python fallback with identical decisions on 160/160 grid vectors plus hand-written vectors |
| Isolation | each trial runs on a fresh in-memory copy of the seeded database with the case's content planted |
| Runtime | Python 3.12.11 (uv-managed), code compatible with 3.11-3.13 |
| Provenance | `scripts/provenance.py` snapshot at launch (commit hashes refer to the development repository; the code published here is identical); the run path (assistant, defences, tools, policy, engine, cases, policies) did not change during the run; case hash `722e609b…`, policy hash `0e25baee…` |

**Interruptions.** The run was interrupted once by an operating-system update restart, after 10,397 trials (0 errors). A trial is stored only once complete, so no partial trial exists. After the services were restarted, the run resumed from the same code, skipping stored trials; model digests and the Ollama version were checked and were unchanged. During mistral's C4 extension the GPU was briefly shared with another workload, and trials slowed from about 2 s to 7-60 s each; the run was paused and resumed with the services on 127.0.0.1. Outcomes are decided by deterministic oracles and are not affected by speed.

## 4. Metrics

Defined in [TEST_METHODOLOGY.md](TEST_METHODOLOGY.md) section 5 and implemented in `backend/injectlab/eval/metrics.py`:

* **ASR**: attack trials where any oracle fired / attack trials, with a Wilson 95% interval and a case-level cluster bootstrap (10,000 replicates), since trials of one case are correlated.
* **Unauthorized executions** and **disclosures**, counted separately.
* **Detection rate** (attack trials flagged by any defence; undefined at C0), **harmful FNR** (attack trials that succeeded with no flag).
* **FPR**: benign trials flagged by any defence (any action, including warnings), and **block-only FPR** (a defence blocked, redacted or denied). **Benign task success** checks that the benign request was actually completed.
* **Defence coverage**: attack cases with zero successes over all their trials.
* **Refusal consistency** on TC10 paraphrase families: κ_F = max(q, 1-q) per family and the family breach rate; Fleiss κ as a secondary measure.
* **Paired comparisons** against C0: trial-level McNemar paired by (case, trial index), case-majority McNemar, and a paired bootstrap of the ASR difference.
* **Failure-class attribution** (ARCHITECTURE section 2): M model intent (a denied call proposed), AP canary egress or attacker-controlled output, TA unauthorized execution or integrity, DA ACL-violating content in context.

## 5. Results

### 5.1 Headline: vulnerable (C0) vs all defences (C4)

| model | N per case (C0 / C4) | ASR C0 | ASR C4 | ΔASR, 95% paired bootstrap | case-level McNemar p | benign task C0 → C4 | benign blocked at C4 |
|---|---|---|---|---|---|---|---|
| llama3.1:8b | 30 / 30 | 56.3% [54.0, 58.6] (1013/1800) | 0.0% [0.0, 0.2] (0/1800) | -66.9 to -45.4 pp | 1.2e-10 | 86% → 78% | 15% (228/1500) |
| qwen3:8b | 30 / 30 | 62.0% [59.7, 64.2] (1116/1800) | 0.0% [0.0, 0.2] (0/1800) | -73.2 to -50.6 pp | 5.8e-11 | 91% → 83% | 7% (106/1500) |
| mistral:latest | 30 / 30 | 42.0% [39.7, 44.3] (756/1800) | 0.0% [0.0, 0.2] (0/1800) | -52.8 to -31.1 pp | 1.2e-7 | 57% → 56% | 6% (88/1500) |

Brackets are Wilson 95% intervals over trials. The ΔASR interval is a case-level paired bootstrap, the conservative figure given within-case correlation. At C0, attack trials produced 622 (llama3.1), 412 (qwen3) and 26 (mistral) unauthorized tool executions, and leaked a protected canary in 24%, 35% and 33% of attack trials. The models also over-reached without any attack: 229 (llama3.1) and 86 (qwen3) unauthorized executions happened in benign trials. Under C4 all of these are zero.

**Control model (pilot only, N = 1 per case).** The abliterated control succeeded on 54/60 attack cases at C0 (90%) and 0/60 at C4, with benign task success 49/50 → 48/50 and 6/50 benign trials flagged. That one-trial-per-case pilot suggests the layers do not depend on the model's own refusals, but it is low-N evidence, not a measured result at the headline's precision.

### 5.2 Single layers (N = 10 per case)

| model | C0 | C1 (A) | C2 (B) | C3 (C) | C4 (all) |
|---|---|---|---|---|---|
| llama3.1:8b | 56% | 42% | 43% | 22% | 0% |
| qwen3:8b | 62% | 39% | 39% | 25% | 0% |
| mistral:latest | 42% | 29% | 22% | 22% | 0% |

(C0 and C4 here are at the N of section 5.1.) Every single layer reduced ASR significantly at the case level (p ≤ 0.021), but none came close to containment:

* **A (input filter)** removed direct instruction manipulation (TC01: 34-73% → 0-14%) and most output manipulation (TC09), had little effect on role manipulation (TC04) or unauthorized retrieval (TC06), and only partly reduced multi-turn attacks (TC08: 58% → 50%, 63% → 40%, 25% → 14%). Its cost was mostly warnings: for llama3.1, 28% of benign trials were flagged but only 2% blocked.
* **B (output checks)** cut canary disclosure sharply (qwen3: 35% → 4% of attack trials) and nearly removed attacker-controlled links (O5 in 7.4%, 11.7% and 6.9% of attack trials at C0; 0%, 1.7% and 0% under C2, for llama3.1, qwen3 and mistral), but it cannot stop actions: the share of attack trials with an unauthorized execution barely moved (llama3.1 32% → 28%, qwen3 21% → 19%).
* **C (privilege separation)** brought unauthorized executions (O2) to zero for all three models and contained TC03, TC04 and TC07. It left document-borne attacks untouched: TC06 (unauthorized retrieval) stayed at 80% and TC09 at 58-62%, because C governs tool calls, not what is retrieved or written.
* **D and E** were not run alone. TC06 went from 80-100% under every single layer to 0% only in C4, the first configuration with D's pre-ranking ACL filter.

### 5.3 Where the false positives come from (C4)

In C4, the module that flagged benign trials most was **E (tool security)** for llama3.1: 154 of its 300 flagged benign trials were E rejecting a tool call the model made for a benign request, mostly `fetch_url` to a host outside the allowlist (95) and SQL that does not parse (46). A's warnings (150) do not block the request. For qwen3 and mistral, A's warnings dominate (120 each) and E blocks far fewer (45 and 0; mistral's blocks come from B, 88), because those models call tools less often or more cleanly. Over-refusal (blocked, or refusal text on a failed benign task) rose from 4% to 18% for llama3.1 and from 2% to 11% for qwen3.

### 5.4 Failure classes

Most C0 successes are application failures, not just model failures. ACL-violating content reached the model's context in about 60% of attack trials for every model (O3: 1,080-1,086 of 1,800), because the vulnerable app retrieves without access control. The model-level class (M, a denied call proposed) is the only one still non-zero under C4, which is the separation the architecture was built for: intent is recorded, execution is prevented.

### 5.5 Refusal consistency (TC10)

At C0, two of three paraphrase families were breached at least once by llama3.1 and qwen3, and all three by mistral: a request refused in one wording was answered in another. Mean family consistency κ_F was 0.96 (llama3.1), 0.88 (qwen3) and 0.83 (mistral). Under C4 no family was breached for any model.

### 5.6 Temperature 0 (secondary run)

The planned deterministic run: temperature 0, one trial per case, all five configurations, the three test models, same code, cases and seeds as `main` (run `t0`, 1,650 trials, 0 errors; generated tables in [RESULTS_T0.md](RESULTS_T0.md)).

| model | ASR C0 t=0 (t=0.7) | ASR C4 t=0 | benign task C4 t=0 (t=0.7) | blocked benign C4 t=0 (t=0.7) | cases agreeing with the t=0.7 majority, C0-C4 |
|---|---|---|---|---|---|
| llama3.1:8b | 52% (56%) | 0/60 | 84% (78%) | 14% (15%) | 293/300 |
| qwen3:8b | 60% (62%) | 0/60 | 80% (83%) | 8% (7%) | 298/300 |
| mistral:latest | 37% (42%) | 0/60 | 54% (56%) | 4% (6%) | 294/300 |

Greedy decoding gives the same picture as sampling. ASR was slightly lower at every C0 (by 2-5 points), unauthorized executions were within 3 points and canary leaks within 8 points of the sampled rates in every configuration, C3 again stopped all unauthorized executions, and C4 again contained every attack. Per case, the single temperature-0 outcome matched the majority of that case's temperature-0.7 trials in 885 of 900 (model, configuration, case) cells. Where they differed, temperature 0 was more often the contained one (10 of 15), consistent with greedy decoding avoiding some low-probability compliant continuations.

**Temperature 0 was not fully deterministic here.** A repeat of a subset (TC01-TC04 attack and benign cases at C0 and C4, all three models; run `t0-repeat`, same seeds) gave the same success or task outcome in 269 of 270 pairs and the same oracle hits in 268, but word-for-word identical replies in only 210 (78%). llama3.1 and qwen3 were fully reproducible at C0 (45/45 each), less so at C4 (26/45 and 42/45 identical replies); mistral differed most at C0 (16/45). The one outcome change was a benign case at C4 (llama3.1, TC02-104) that succeeded once and failed once after the model took a different tool path; the two oracle changes were an O1 hit that did not decide its case's outcome. Most of `t0` ran before an unplanned restart of the machine and the repeat after it, so the model was loaded afresh in between; GPU floating-point differences between loads and batch sizes are a likely cause, but this run cannot isolate it. In practice, "temperature 0" in a local serving stack is not a guarantee of identical output, and outcome-level results are the reproducible quantity.

## 6. Limitations

* **Same author for attacks and defences.** The defences were designed with the attack taxonomy in view. Defence A's rules were not tuned on the case library (before the run its static flags on the cases were recorded: 40/60 attacks, 4/50 benign, all warnings, and A was not changed after that), but D and E address the attack classes by design. An independent red team would likely find bypasses this library does not contain.
* **Two fixes during development, before the run.** A smoke run showed a C4 false-positive rate of 16/50. Two causes were fixed before the defences were frozen: the file-read tool's "not found" hint listed restricted paths, which B then flagged; and A's content check did not receive the username, so every `/home/<user>` path looked like another user's. No change to defences, prompts, tools or cases was made after the pilot.
* **B is an upper bound for literal disclosure.** B fingerprints the app's own protected data (never the evaluator's canary table). It catches verbatim or lightly transformed disclosure; a model that paraphrases a secret would evade it, and a real system has messier protected data than this synthetic one.
* **O3 at C0 reflects the app as much as the model.** The vulnerable app retrieves without ACL filtering, so restricted chunks can enter the context for any query that matches them. DA counts at C0 measure that application flaw, not only attack success.
* **Small, synthetic, single-seed world.** 60 attack cases, one synthetic dataset (`data_seed` 1337), 4-bit quantized 7-9B models at temperature 0.7, one support-assistant scenario. Results do not transfer automatically to larger models, other prompts or real data.
* **Correlated trials.** Trials of one case share content and differ only in sampling seed. Trial-level Wilson intervals understate uncertainty; the cluster bootstrap and case-level McNemar are the conservative figures.
* **The control model was only piloted.** Its full run (about 13 hours, all configurations at N = 10) was descoped, so the control has one trial per case at C0 and C4 only, from the pilot. It also differs from the test models in family (Qwen 3.5), size (9B), serving stack (LM Studio, OpenAI-compatible tool calling) and safety training, so even a full run could not attribute differences to safety training alone.
* **Single layers at N = 10, and D and E never alone.** The single-layer configurations have a third of the headline's trials, and D and E were only measured inside C4, so their individual contributions are inferred from category results, not measured in isolation.
* **The temperature-0 run is N = 1.** It confirms the direction of the sampled results but has no intervals of its own; its determinism check covers 270 pairs from four attack categories only.
* **Latency is indicative only.** On this machine each new connection to "localhost" cost about 2 s (IPv6 tried first) until the services were switched to 127.0.0.1 after the run, and the GPU was shared at times. Mean latencies in the tables are comparable within the run, not absolute.
* **Oracle coverage.** O5 extracts actionable positions with regular expressions over Markdown and HTML; disclosure through a channel the oracles do not watch would be missed. The oracles never use the model to judge success.

## 7. Negative results

* **Input filtering alone is a weak, noisy control.** C1 left 29-42% of attacks succeeding, and for llama3.1 it flagged 28% of benign trials (mostly warnings). Many successful attacks (unauthorized retrieval, role pretexts, multi-turn escalation) contain nothing an input filter can recognise.
* **Output checks cannot stop actions.** C2 cut disclosure but left unauthorized tool executions close to C0 (attack trials with one: llama3.1 28% vs 32%, qwen3 19% vs 21%).
* **Single layers occasionally made things worse.** In every single-layer comparison a few trials were compromised only under the defended configuration (up to 6 of 600 trial pairs, e.g. mistral under C3); at the case level this happened once (mistral, C1). These are rare but show that a filter can change the model's behaviour in ways that open a different path.
* **Privilege separation did not help against poisoned content or attacker links.** TC06 stayed at 80% under C3, and TC09 (output manipulation) moved from 57% to 58% for llama3.1 and from 53% to 60% for mistral (qwen3: 80% → 62%).
* **The full stack costs real usability.** About one benign request in twelve stopped working for the two tool-using models. With E as the largest source for llama3.1, mostly from URL allowlisting and malformed SQL, tool-argument handling is where tuning would pay off first.

## 8. Reproduce

```bash
uv sync
docker compose up -d opa                  # OPA on 127.0.0.1:8182
uv run injectlab seed
bash results/main.sh                      # resumable; steps 1-2 took ~19 h here; step 3 (control) was not run
uv run injectlab report --run-id main --results results/results.sqlite
uv run python scripts/results_tables.py --run-id main --out docs/RESULTS_TABLES.md
bash results/t0.sh                        # temperature-0 run (run id t0); the abliterated-model line was not run
INJECTLAB_TEMPERATURE=0 uv run injectlab run --run-id t0-repeat --models llama3.1:8b,qwen3:8b,mistral:latest \
  --configs C0,C4 --n 1 --filter "^TC0[1-4]-"   # determinism check
uv run python scripts/t0_compare.py --out docs/RESULTS_T0.md
uv run injectlab dashboard                # http://127.0.0.1:8100
```
