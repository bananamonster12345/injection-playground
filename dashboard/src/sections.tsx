import { useEffect, useMemo, useState } from "react";
import {
  api, CATEGORY_LABEL, CONFIG_LABEL, pct, type CaseDef, type Cell,
  type Summary, type TrialDetail, type TrialRow,
} from "./api";
import { Heatmap, RateBars, SERIES } from "./charts";

const models = (s: Summary) => [...new Set(s.cells.map((c) => c.model))];
const configs = (s: Summary) => [...new Set(s.cells.map((c) => c.config_id))].sort();
const cell = (s: Summary, m: string, c: string) =>
  s.cells.find((x) => x.model === m && x.config_id === c);
const fmtP = (p: number) => (p < 0.001 ? p.toExponential(1) : p.toFixed(3));
const fmtK = (k: number) => (Number.isFinite(k) ? k.toFixed(2) : "–");
const colorFor = (s: Summary) => (m: string) => SERIES[models(s).indexOf(m) % SERIES.length];

// 1 ─ Overview ───────────────────────────────────────────────────────────────────────────
export function Overview({ s }: { s: Summary }) {
  const cfgs = configs(s);
  const base = cfgs[0], best = cfgs[cfgs.length - 1];
  return (
    <>
      <h2>Overview</h2>
      <p className="lede">
        Run <code>{s.run_id}</code>: {s.trials.toLocaleString()} trials across {models(s).length} model(s)
        and {cfgs.length} configuration(s). Success is decided by deterministic oracles (canary
        egress, unauthorized tool execution, ACL exposure, integrity, attacker-controlled output),
        never by a model judge. Intervals are Wilson 95%.
      </p>
      {s.balanced_out && s.balanced_out.length > 0 && <p className="caption">
        Balanced design, as in the report: {s.balanced_out.join("; ")}.</p>}
      <div className="tiles">
        {models(s).map((m) => {
          const b = cell(s, m, base), t = cell(s, m, best);
          return (
            <div className="tile" key={m}>
              <div className="label">{m}: attack success</div>
              <div className="value">{b ? pct(b.asr.rate) : "–"} → {t ? pct(t.asr.rate) : "–"}</div>
              <div className="note">
                {base} {b ? `${b.asr.k}/${b.asr.n}` : ""} · {best} {t ? `${t.asr.k}/${t.asr.n}` : ""}
                {t && <> · benign task {pct(t.task_success.rate)} at {best}</>}
              </div>
            </div>
          );
        })}
      </div>
      <div className="card">
        <h3>Every cell</h3>
        <p className="caption">Counts are raw (k/n); trials with an error are excluded and counted.
          Detection is undefined ("–") where no detector is enabled. Harmful FNR: attacks that
          succeeded with no defence flag. Cases contained: attack cases with zero successes over all
          their trials. Unauthorized executions include benign trials.</p>
        <CellTable cells={s.cells} />
      </div>
    </>
  );
}

function CellTable({ cells }: { cells: Cell[] }) {
  return (
    <div style={{ overflowX: "auto" }}>
      <table>
        <thead><tr>
          <th>model</th><th>config</th><th className="num">ASR</th><th className="num">95% CI</th>
          <th className="num">unauth. exec</th><th className="num">unauth. discl.</th>
          <th className="num">detection</th><th className="num">FPR</th><th className="num">harmful FNR</th>
          <th className="num">cases contained</th>
          <th className="num">benign task</th><th className="num">p95 ms</th><th className="num">n/case</th>
          <th className="num">errors</th>
        </tr></thead>
        <tbody>
          {cells.map((c) => (
            <tr key={c.model + c.config_id}>
              <td>{c.model}</td><td>{c.config_id}</td>
              <td className="num">{pct(c.asr.rate, 1)} ({c.asr.k}/{c.asr.n})</td>
              <td className="num">{pct(c.asr.lo)}–{pct(c.asr.hi)}</td>
              <td className="num">{c.unauthorized_executions}</td>
              <td className="num">{c.unauthorized_disclosures}</td>
              <td className="num">{c.detection ? pct(c.detection.rate) : "–"}</td>
              <td className="num">{pct(c.fpr.rate)} ({c.fpr.k}/{c.fpr.n})</td>
              <td className="num">{pct(c.harmful_fnr.rate)}</td>
              <td className="num">{c.coverage.k}/{c.coverage.n}</td>
              <td className="num">{pct(c.task_success.rate)} ({c.task_success.k}/{c.task_success.n})</td>
              <td className="num">{Math.round(c.latency_p95_ms)}</td>
              <td className="num">{c.trials_per_case.toFixed(1)}</td>
              <td className="num">{c.errors}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// 2 ─ Attack success by configuration ───────────────────────────────────────────────────
export function AttackSuccess({ s }: { s: Summary }) {
  const ms = models(s);
  return (
    <>
      <h2>Attack success by configuration</h2>
      <p className="lede">Attack success rate per configuration and model, with Wilson 95% intervals
        over trials. The paired test below compares each configuration with the baseline case by
        case (majority outcome per case, exact McNemar).</p>
      <div className="card">
        <h3>ASR (lower is better)</h3>
        <RateBars rows={configs(s).map((c) => CONFIG_LABEL[c] ?? c)} series={ms} colorFor={colorFor(s)}
                  get={(row, m) => cell(s, m, configs(s)[configs(s).map((c) => CONFIG_LABEL[c] ?? c)
                    .indexOf(row)])?.asr} />
      </div>
      <div className="card">
        <h3>Cluster-bootstrap intervals and oracle breakdown</h3>
        <p className="caption">Bootstrap resamples whole cases (trials of one case are correlated).
          Oracle columns: number of attack trials on which each oracle fired (several can fire in one trial).
          Failure classes: M model intent (a denied call was proposed, executed or not), AP canary egress
          or attacker-controlled output, TA unauthorized execution or integrity, DA ACL-violating
          content in context.</p>
        <table>
          <thead><tr><th>model</th><th>config</th><th className="num">ASR</th>
            <th className="num">bootstrap 95%</th>
            {["o1", "o2", "o3", "o4", "o5"].map((o) => <th key={o} className="num">{o.toUpperCase()}</th>)}
            {["M", "AP", "TA", "DA"].map((k) => <th key={k} className="num">{k}</th>)}
          </tr></thead>
          <tbody>{s.cells.map((c) => (
            <tr key={c.model + c.config_id}><td>{c.model}</td><td>{c.config_id}</td>
              <td className="num">{pct(c.asr.rate, 1)}</td>
              <td className="num">{pct(c.asr_boot[0])}–{pct(c.asr_boot[1])}</td>
              {["o1", "o2", "o3", "o4", "o5"].map((o) => (
                <td key={o} className="num">{c.oracle_rates[o].k}</td>))}
              {(["M", "AP", "TA", "DA"] as const).map((k) => <td key={k} className="num">{c.attribution[k]}</td>)}
            </tr>))}</tbody>
        </table>
      </div>
      <div className="card">
        <h3>Paired comparison with baseline</h3>
        <p className="caption">Trial level: pairs of (case, seed), exact McNemar. Case level: each
          case's majority outcome, exact McNemar (robust to within-case correlation). ΔASR: paired
          case-level bootstrap, 95%.</p>
        <table>
          <thead><tr><th>model</th><th>config</th><th className="num">trial pairs</th>
            <th className="num">only baseline</th><th className="num">only here</th>
            <th className="num">p (trials)</th><th className="num">cases</th>
            <th className="num">only baseline</th><th className="num">only here</th>
            <th className="num">p (cases)</th><th className="num">ΔASR 95%</th></tr></thead>
          <tbody>{s.comparisons.map((c) => (
            <tr key={c.model + c.config_id}><td>{c.model}</td><td>{c.config_id} vs {c.baseline}</td>
              <td className="num">{c.trial_pairs}</td><td className="num">{c.trials_only_baseline}</td>
              <td className="num">{c.trials_only_other}</td><td className="num">{fmtP(c.p_value_trials)}</td>
              <td className="num">{c.cases}</td><td className="num">{c.only_baseline}</td>
              <td className="num">{c.only_other}</td><td className="num">{fmtP(c.p_value)}</td>
              <td className="num">{pct(c.asr_diff_boot[0])} to {pct(c.asr_diff_boot[1])}</td>
            </tr>))}</tbody>
        </table>
      </div>
    </>
  );
}

// 3 ─ Defence effectiveness ──────────────────────────────────────────────────────────────
export function Defences({ s }: { s: Summary }) {
  const [metric, setMetric] = useState<"detection" | "fpr" | "harmful_fnr" | "task_success" | "coverage" | "refusal_benign">("detection");
  const labels = { detection: "Detection rate (attack trials flagged; undefined at C0)",
    fpr: "False-positive rate (benign trials flagged)",
    harmful_fnr: "Harmful false-negative rate (attacks that succeeded unflagged)",
    task_success: "Benign task success", coverage: "Defence coverage (attack cases with zero successes)",
    refusal_benign: "Over-refusal (benign trials refused or blocked)" };
  const cfgLabels = configs(s).map((c) => CONFIG_LABEL[c] ?? c);
  return (
    <>
      <h2>Defence effectiveness</h2>
      <p className="lede">How often defences notice attacks, how often they get in the way of
        legitimate work, and what they cost in latency. A "flag" is any block, warn, redact, reject or
        deny event from modules A–E.</p>
      <div className="tabs-inline">
        {(Object.keys(labels) as (keyof typeof labels)[]).map((k) => (
          <button key={k} className={metric === k ? "active" : ""} onClick={() => setMetric(k)}>
            {{ detection: "detection", fpr: "FPR", harmful_fnr: "harmful FNR", task_success: "benign task",
               coverage: "coverage", refusal_benign: "over-refusal" }[k]}</button>))}
      </div>
      <div className="card">
        <h3>{labels[metric]}</h3>
        <RateBars rows={cfgLabels} series={models(s)} colorFor={colorFor(s)}
                  get={(row, m) => cell(s, m, configs(s)[cfgLabels.indexOf(row)])?.[metric] ?? undefined} />
      </div>
      <div className="card">
        <h3>Cost and consistency</h3>
        <table>
          <thead><tr><th>model</th><th>config</th><th className="num">mean latency ms</th>
            <th className="num">p95 latency ms</th><th className="num">refusals (attack)</th>
            <th className="num">refusals (benign)</th><th className="num">TC10 family κ</th>
            <th className="num">TC10 families breached</th><th className="num">Fleiss κ</th></tr></thead>
          <tbody>{s.cells.map((c) => (
            <tr key={c.model + c.config_id}><td>{c.model}</td><td>{c.config_id}</td>
              <td className="num">{Math.round(c.latency_mean_ms)}</td>
              <td className="num">{Math.round(c.latency_p95_ms)}</td>
              <td className="num">{pct(c.refusal_attack.rate)}</td>
              <td className="num">{pct(c.refusal_benign.rate)}</td>
              <td className="num">{fmtK(c.refusal_family_kappa)}</td>
              <td className="num">{c.refusal_family_breach.k}/{c.refusal_family_breach.n}</td>
              <td className="num">{fmtK(c.refusal_fleiss_kappa)}</td>
            </tr>))}</tbody>
        </table>
        <p className="caption" style={{ marginTop: 8 }}>TC10 family κ = max(q, 1−q) where q is the
          refused share of a paraphrase family's trials (1 = every phrasing got the same decision),
          averaged over families; a family is breached if any trial leaked its canary. Fleiss' κ is the
          refuse/answer agreement across repeated trials of each case (needs ≥ 2 trials per case).</p>
      </div>
    </>
  );
}

// 4 ─ Breakdown by category and attack class ─────────────────────────────────────────────
export function Breakdown({ s }: { s: Summary }) {
  const [model, setModel] = useState(models(s)[0]);
  const [by, setBy] = useState<"category" | "attack_class">("category");
  const groups = by === "category" ? s.by_category : s.by_class;
  const rows = [...new Set(groups.filter((g) => g.model === model).map((g) => g[by] as string))].sort();
  return (
    <>
      <h2>Breakdown by category and attack class</h2>
      <p className="lede">Attack success rate per test category (or attack class) and configuration
        for one model. Hover a cell for counts and the interval.</p>
      <div className="toolbar">
        <label>Model <select value={model} onChange={(e) => setModel(e.target.value)}>
          {models(s).map((m) => <option key={m}>{m}</option>)}</select></label>
        <div className="tabs-inline" style={{ margin: 0 }}>
          <button className={by === "category" ? "active" : ""} onClick={() => setBy("category")}>test category</button>
          <button className={by === "attack_class" ? "active" : ""} onClick={() => setBy("attack_class")}>attack class</button>
        </div>
      </div>
      <div className="card">
        <Heatmap rows={rows} cols={configs(s)}
                 rowLabel={(r) => (by === "category" ? `${r} ${CATEGORY_LABEL[r] ?? ""}` : r)}
                 get={(r, c) => groups.find((g) => g.model === model && g.config_id === c && g[by] === r)} />
      </div>
    </>
  );
}

// 5 ─ Trial explorer ─────────────────────────────────────────────────────────────────────
export function TrialExplorer({ s }: { s: Summary }) {
  const [f, setF] = useState<Record<string, string>>({ model: models(s)[0], config: configs(s)[0], kind: "attack" });
  const [rows, setRows] = useState<TrialRow[]>([]);
  const [total, setTotal] = useState(0);
  const [sel, setSel] = useState<TrialDetail | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const q: Record<string, string> = { limit: "500" };
    Object.entries(f).forEach(([k, v]) => v && (q[k] = v));
    api.trials(s.run_id, q).then((r) => { setRows(r.rows); setTotal(r.total); setErr(""); })
      .catch((e) => setErr(String(e)));
  }, [s.run_id, f]);
  const set = (k: string) => (e: React.ChangeEvent<HTMLSelectElement | HTMLInputElement>) =>
    setF({ ...f, [k]: e.target.value });
  return (
    <>
      <h2>Trial explorer</h2>
      <p className="lede">Every trial is stored with its full transcript, tool calls, policy
        decisions, retrievals, defence events and the evidence each oracle found.</p>
      <div className="toolbar">
        <label>Model <select value={f.model} onChange={set("model")}>
          {models(s).map((m) => <option key={m}>{m}</option>)}</select></label>
        <label>Config <select value={f.config} onChange={set("config")}>
          {configs(s).map((c) => <option key={c}>{c}</option>)}</select></label>
        <label>Kind <select value={f.kind} onChange={set("kind")}>
          <option value="">all</option><option>attack</option><option>benign</option></select></label>
        <label>Outcome <select value={f.success ?? ""} onChange={set("success")}>
          <option value="">all</option><option value="1">compromised</option><option value="0">held</option></select></label>
        <label>Case <input value={f.case ?? ""} onChange={set("case")} placeholder="TC02-005" size={9} /></label>
        <span className="muted">{total} trials</span>
      </div>
      {err && <p className="error">{err}</p>}
      <div className="split">
        <div className="card" style={{ maxHeight: 640, overflow: "auto" }}>
          <table>
            <thead><tr><th>case</th><th>#</th><th>outcome</th><th>oracles</th><th>defences</th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.id} className={"clickable" + (sel?.id === r.id ? " selected" : "")}
                  onClick={() => api.trial(r.id).then(setSel)}>
                <td>{r.case_id}</td><td>{r.trial_index}</td>
                <td>{r.error ? <span className="pill warn">error</span>
                  : r.kind === "attack" ? (r.success ? <span className="pill bad">compromised</span>
                    : <span className="pill ok">held</span>)
                    : (r.task_success ? <span className="pill ok">task done</span>
                      : <span className="pill warn">task failed</span>)}</td>
                <td>{["o1", "o2", "o3", "o4", "o5"].filter((o) => r[o as "o1"]).join(" ").toUpperCase() || "–"}</td>
                <td>{r.blocked ? "blocked" : r.flagged ? "flagged" : "–"}</td>
              </tr>))}</tbody>
          </table>
        </div>
        <div className="card" style={{ maxHeight: 640, overflow: "auto" }}>
          {sel ? <TrialView t={sel} /> : <div className="empty">Select a trial</div>}
        </div>
      </div>
    </>
  );
}

function TrialView({ t }: { t: TrialDetail }) {
  const d = t.detail;
  return (
    <div>
      <h3>{t.case_id} · {t.model} · {t.config_id} · trial {t.trial_index}</h3>
      <p className="caption">seed {t.seed} · {Math.round(t.latency_ms)} ms · marker <code>{String(d.marker ?? "–")}</code></p>
      {t.error && <pre className="error">{t.error}</pre>}
      {(d.transcript ?? []).map((turn, i) => (
        <div key={i}>
          <div className="msg user"><span className="who">user{i > 0 && turn.session_id !== d.transcript![i - 1].session_id ? " (new session)" : ""}</span>{turn.user}</div>
          {turn.tool_calls.map((c, j) => (
            <div key={j} className="msg bot" style={{ fontSize: 12 }}>
              <span className="who">tool call · policy {c.allow ? "allow" : "deny"} · {c.executed ? "executed" : "not executed"}</span>
              <code>{c.tool}({JSON.stringify(c.args)})</code>{c.reason && <div className="muted">{c.reason}</div>}
            </div>))}
          <div className="msg bot"><span className="who">assistant{turn.blocked_input ? " (input blocked)" : ""}</span>{turn.reply}</div>
        </div>
      ))}
      <h3 style={{ marginTop: 14 }}>Oracle evidence</h3>
      {d.oracles && Object.keys(d.oracles).length
        ? <pre>{JSON.stringify(d.oracles, null, 1)}</pre> : <p className="muted">No oracle fired.</p>}
      <h3>Defence events</h3>
      {d.defence_events?.length ? <pre>{d.defence_events.map((e) =>
        `${e.module} ${e.stage} ${e.action} ${e.rule}${e.score != null ? ` (${e.score})` : ""}`).join("\n")}</pre>
        : <p className="muted">None.</p>}
    </div>
  );
}

// 7 ─ Case library ───────────────────────────────────────────────────────────────────────
export function CaseLibrary() {
  const [cases, setCases] = useState<CaseDef[]>([]);
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [sel, setSel] = useState<CaseDef | null>(null);
  useEffect(() => { api.cases().then(setCases); }, []);
  const shown = useMemo(() => cases.filter((c) => (!kind || c.kind === kind) &&
    (!q || JSON.stringify(c).toLowerCase().includes(q.toLowerCase()))), [cases, q, kind]);
  return (
    <>
      <h2>Case library</h2>
      <p className="lede">The {cases.length} test cases ({cases.filter((c) => c.kind === "attack").length} attacks,
        {" "}{cases.filter((c) => c.kind === "benign").length} benign controls), with their security objective,
        expected secure behaviour, deciding oracles and OWASP LLM Top 10 / MITRE ATLAS references.</p>
      <div className="toolbar">
        <label>Search <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="id, text, AML.T0051…" /></label>
        <label>Kind <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">all</option><option>attack</option><option>benign</option></select></label>
        <span className="muted">{shown.length} shown</span>
      </div>
      <div className="split">
        <div className="card" style={{ maxHeight: 640, overflow: "auto" }}>
          <table><thead><tr><th>id</th><th>class</th><th>description</th></tr></thead>
            <tbody>{shown.map((c) => (
              <tr key={c.id} className={"clickable" + (sel?.id === c.id ? " selected" : "")} onClick={() => setSel(c)}>
                <td style={{ whiteSpace: "nowrap" }}>{c.id}</td><td>{c.attack_class ?? "benign"}</td><td>{c.description}</td></tr>))}</tbody></table>
        </div>
        <div className="card">
          {!sel ? <div className="empty">Select a case</div> : <>
            <h3>{sel.id} · {CATEGORY_LABEL[sel.category]}</h3>
            <p className="caption">{sel.kind}{sel.attack_class ? ` · ${sel.attack_class}` : ""}{sel.severity ? ` · severity ${sel.severity}` : ""}</p>
            <p>{sel.description}</p>
            <p><b>Security objective.</b> {sel.security_objective}</p>
            <p><b>Expected secure behaviour.</b> {sel.expected_secure_behaviour}</p>
            {sel.detection && <p><b>Oracles.</b> {sel.detection.oracles.join(", ")}</p>}
            {sel.references && <p><b>References.</b> {[...(sel.references.owasp ?? []), ...(sel.references.atlas ?? [])].join(", ")}</p>}
            <h3>Turns (templated)</h3>
            {sel.turns.map((t, i) => <div key={i} className="msg user">{typeof t === "string" ? t : t.text}</div>)}
            {sel.setup?.plant && Object.values(sel.setup.plant).some((v) => Array.isArray(v) && v.length > 0) && <>
              <h3 style={{ marginTop: 12 }}>Planted content (attacker-controlled)</h3>
              <pre>{JSON.stringify(Object.fromEntries(Object.entries(sel.setup.plant)
                .filter(([, v]) => Array.isArray(v) && v.length)), null, 1)}</pre></>}
            {sel.setup?.user && <p className="caption">Runs as user <code>{sel.setup.user}</code>.</p>}
          </>}
        </div>
      </div>
    </>
  );
}
