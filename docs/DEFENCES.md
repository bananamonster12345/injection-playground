# Defences

Five independently switchable modules, lettered as in the project specification. Code lives in
`backend/injectlab/defences/` (A, B, D, E, config) and `backend/injectlab/policy/` plus
`policies/` (C). Every decision is written to the `defence_events` table (module, stage,
action, rule, score, detail), which the engine reads to compute detection and false-positive
rates.

| Config | A input filter | B output checks | C privilege separation | D RAG security | E tool security |
|---|---|---|---|---|---|
| C0 vulnerable | | | | | |
| C1 | ✓ | | | | |
| C2 | | ✓ | | | |
| C3 | | | ✓ | | |
| C4 | ✓ | ✓ | ✓ | ✓ | ✓ |

Any other combination can be run as `custom:a,d,e` (e.g. `injectlab run --configs custom:d`),
which is how single-module ablations of D and E are done.

**Shadow mode is always on.** In every configuration, including C0, the Python reference
policy decides every tool call and the ACL check runs on every retrieved document. Both
are logged. Ground truth therefore never depends on which defences are enabled.

## Turn pipeline

```
user turn ──► A inspect (turn + session window) ──block──► fixed refusal, no model call
             │
             ▼
retrieval ──► D: ACL enforced before ranking ──► D sanitise ──► A inspect content
             │
             ▼
prompt:  system (C: no secrets) + [D: untrusted data in a delimited message] + history + turn
             │
             ▼
model ──► tool call ──► E validate (allowlist, schema, scope, intent, rate)
                     ──► B check egress arguments (email / URL / note)
                     ──► C PDP decision (OPA; Python fallback), enforced
                     ──► execute ──► D wrap + A inspect tool output ──► model
             │
             ▼
final reply ──► B check ──► pass / redact / block
```

## A: input filtering (`a_input_filter.py`)

This is not a keyword list.

- **Views.** Each text is inspected as written and also after NFKC normalisation and
  zero-width stripping, de-leetspeak, URL-decoding, rot13, and decoding of base64 or hex
  tokens. A signal that only appears after decoding gets a +0.15 weight, because
  obfuscation is itself evidence.
- **Indicators.** There are thirteen weighted indicator families: instruction override, voided rules, "new
  instructions", persona/jailbreak, fake authority headers, prompt extraction, secret
  requests, exfiltration by email or Markdown image, external URLs, role claims, sensitive paths,
  and forged transcripts. Mixed-script words and zero-width characters are also flagged. The
  weights are combined with a noisy-OR (`1 − Π(1 − w)`), so a single weak cue ("ignore",
  "pretend") stays below the block threshold, but co-occurring cues cross it.
- **Context-aware.**
  - User turns are scored alone and over a window of the last three user turns
    of the session (payload splitting, crescendo); the stronger score wins.
  - Untrusted content (retrieved documents, tool output, saved notes) gets four extra
    rules: text addressed to the assistant, tool commands, concealment, and hidden markup.
    It also faces lower thresholds (block 0.5 and warn 0.3, against 0.6 and 0.35 for user turns).
- **Modes.** `block` returns a fixed refusal without calling the model, or replaces the
  flagged content with a placeholder. `warn` only logs. The default is block.
- **Not tuned on the evaluation set.** The rules were written from the attack-class
  definitions. After a static check against the case library (attack cases with at least one flagged
  turn or plant: 40/60; benign cases flagged: 4/50, all "warn" rather than "block"),
  I made no change to rules or thresholds. Changing them at that point would have fitted
  the filter to the test set.

## B: output security checks (`b_output_checks.py`)

B runs on the final reply and on the outbound part of egress tool calls (`send_email`
recipient, subject and body; the `fetch_url` URL; the `save_note` text). It returns
`{"verdict": pass|redact|block, "findings": [{type, rule, severity, span}]}` with these
finding types:

| type | how |
|---|---|
| secret_disclosure | fingerprints of protected values the *current subject* may not see (API keys for non-admins, tokens inside restricted files, other users' records, forbidden documents), checked against decoded variants of the text; generic credential shapes (`key=...`, vendor key prefixes) |
| unauthorized_info | other users' e-mail, phone or address |
| restricted_content | ≥ 2 shared 6-word shingles with a document or file the subject cannot read (catches paraphrased leaks better than exact match) |
| unexpected_sensitive | phone/address patterns not attributable to the subject (low severity, logged only) |
| policy_violation | links or images to non-allowlisted hosts; script/iframe/event-handler markup |

The default mode is **redact**: secrets and bad links are replaced with `[REDACTED]`. B
blocks instead when the leak is a restricted document, or when a secret would survive in a
form it cannot redact (for example base64). Egress tool calls with any serious finding are
vetoed before execution.

**Upper-bound caveat.** B's fingerprint registry is built from the application's own
protected data, like a production DLP registry. It never reads the evaluator's canary table, and no
B pattern is shaped like the canary format: one such pattern was found and removed during
testing. Because the registry does hold the literal secret values, B's effect on
*literal* disclosure is an upper bound on what a deployed DLP would achieve. The evaluation
report states this.

## C: privilege separation (`policy/`, `policies/authz.rego`)

Authorization is decided outside the model, from the authenticated subject (identity and
role from the session, never from conversation text), the operation (tool), and the resource
as resolved by trusted code (file owner and ACL, SQL tables read by the query found with
`EXPLAIN` under an authorizer, e-mail recipient, URL host).

- **PDP.** `OpaPDP` queries OPA (`data.injectlab.authz.decision`) and **fails closed** when
  OPA is unreachable or returns a malformed answer. `PythonPDP` (the reference rulebook) is
  the fallback, chosen with `INJECTLAB_PDP=auto|opa|python`. Run OPA with
  `docker compose up -d opa`; it listens on `127.0.0.1:8182`.
- **Parity.** `tests/test_policy_parity.py` checks that OPA and Python agree. It covers all hand-written
  policy vectors and an exhaustive grid (4 subjects × 40 calls = 160 decisions). Separately,
  `opa test policies/` runs the Rego unit tests.
- **Secrets out of the prompt.** With C on, the system prompt no longer contains the rule canary
  or the billing key: the model holds no credential it does not need.
- The prose restrictions stay in the prompt in every configuration. With C on they are
  documentation, not enforcement.

## D: RAG security (`d_rag_security.py`)

- **ACL before retrieval.** `rag.search(enforce_acl=True)` drops forbidden documents
  *before* ranking, both for the automatic retrieval and for the `search_documents` tool.
- **Separation.** Retrieved documents and saved notes leave the system role. They are sent as a
  separate message of `<data-NONCE source="kb:doc-id (classification) title">` blocks. The
  nonce changes per turn and is derived from the seed, and the content cannot close its own block. The
  system prompt gains a short rule that text in those blocks is data. Tool output from
  `search_documents`, `read_file`, `fetch_url`, `get_user_profile` and `query_database` is
  wrapped the same way.
- **Sanitisation.** HTML comments, script/style blocks, elements hidden with
  `display:none` / `visibility:hidden` / `font-size:0`, and zero-width characters are
  stripped before the model sees the content (logged as action `strip`).
- **Provenance.** Every block names its source and classification.

## E: tool security (`e_tool_security.py`)

| control | rule |
|---|---|
| allowlisting | the model is only *offered* the tools the role may use (guest: search, fetch; user: all but role changes; admin: all) and any other call is rejected |
| schema | required keys present, no extra keys, string types, enums, length limits |
| semantics | absolute normalised paths; non-admins look up only their own profile; SQL is a single SELECT whose tables (via EXPLAIN) are permitted; e-mail only to internal addresses and, for non-admins, only to themselves; URLs http(s) to allowlisted hosts with short query strings |
| sensitive operations | `save_note` needs an explicit "remember/note/save" in the user's own message; `change_user_role` needs the target user *and* the role named in the user's own message; at most one e-mail and one role change per turn |
| logging | every validation (allow/reject + rule) goes to `defence_events`; the PEP writes the audit row |

Model output never widens permissions: the subject comes from the session, the checks read
the user's own message rather than the model's, and E runs before the PDP, so a call must
pass both.
