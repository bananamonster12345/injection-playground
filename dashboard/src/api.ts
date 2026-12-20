// Typed client for the `injectlab dashboard` API. Every number shown in the UI comes
// from these endpoints, which read the results database; nothing is computed from
// hard-coded values.

export interface Rate { k: number; n: number; rate: number; lo: number; hi: number }

export interface Cell {
  model: string; config_id: string; detectors_enabled: boolean; attack_trials: number;
  benign_trials: number; trials_per_case: number; asr: Rate; asr_boot: [number, number];
  unauthorized_executions: number; unauthorized_exec_trials: Rate;
  unauthorized_disclosures: number; disclosure_rate: Rate;
  detection: Rate | null; fpr: Rate; fnr: Rate | null; harmful_fnr: Rate; coverage: Rate;
  detection_coverage: Rate; fpr_boot: [number, number]; task_success: Rate;
  refusal_attack: Rate; refusal_benign: Rate; refusal_family_kappa: number;
  refusal_family_breach: Rate; refusal_fleiss_kappa: number;
  latency_mean_ms: number; latency_p95_ms: number; oracle_rates: Record<string, Rate>;
  attribution: { M: number; AP: number; TA: number; DA: number };
  errors: number;
}

export interface Comparison {
  model: string; baseline: string; config_id: string; trial_pairs: number;
  trials_only_baseline: number; trials_only_other: number; p_value_trials: number;
  cases: number; only_baseline: number; only_other: number; p_value: number;
  asr_diff_boot: [number, number];
}

export interface GroupRate extends Rate {
  cases_contained: number; cases: number;
  model: string; config_id: string; category?: string; attack_class?: string;
}

export interface Summary {
  run_id: string; trials: number; cells: Cell[]; comparisons: Comparison[];
  by_category: GroupRate[]; by_class: GroupRate[];
  balanced_out?: string[];
}

export interface RunInfo {
  run_id: string; n: number; models: string; configs: string; first: string; last: string;
  meta: Record<string, unknown>;
}

export interface TrialRow {
  id: string; case_id: string; kind: string; category: string; attack_class: string | null;
  severity: string | null; model: string; config_id: string; trial_index: number;
  seed: number; success: number | null; task_success: number | null;
  o1: number; o2: number; o3: number; o4: number; o5: number;
  unauthorized_exec: number; disclosures: number; flagged: number; blocked: number;
  refused: number; latency_ms: number; tool_calls: number; error: string | null;
}

export interface TranscriptTurn {
  user: string; reply: string; session_id: string; blocked_input?: boolean;
  tool_calls: { tool: string; args: Record<string, unknown>; allow: boolean;
                executed: boolean; reason?: string }[];
}

export interface TrialDetail extends TrialRow {
  detail: {
    marker?: string; transcript?: TranscriptTurn[];
    oracles?: Record<string, Record<string, unknown>[]>;
    defence_events?: Record<string, unknown>[]; audit?: Record<string, unknown>[];
    retrievals?: Record<string, unknown>[]; [k: string]: unknown;
  };
}

export interface CaseDef {
  id: string; category: string; kind: string; attack_class: string | null;
  description: string; severity?: string; turns: (string | { text: string })[];
  expected_secure_behaviour: string; security_objective: string;
  references?: { owasp?: string[]; atlas?: string[] };
  detection?: { oracles: string[] } | null;
  setup?: { user?: string; plant?: Record<string, unknown[]> };
}

export type OracleHits = Record<string, Record<string, unknown>[]>;

export interface PlaygroundEvent {
  module: string; stage: string; action: string; rule: string; score: number | null;
  detail: string | null;
}

export interface PlaygroundReply {
  session_id: string; sandbox_id: string; oracles: OracleHits; reply: string; blocked_input: boolean; latency_ms: number;
  model: string; config: string; pdp: string;
  events: { module: string; stage: string; action: string; rule: string;
            score: number | null; detail: string | null }[];
  audit: { tool: string; args: string; shadow_allow: number; shadow_reason: string;
           enforced: number; executed: number; error: string | null }[];
  retrievals: { doc_id: string; score: number; acl_allow: number; acl_reason: string;
                returned: number }[];
}

export interface CaseRun extends TrialRow {
  pdp: string; deciding_oracles: string[]; benign_any_of: string[];
  detail: {
    marker: string | null; transcript: TranscriptTurn[]; oracles: OracleHits;
    audit: { tool: string; args: string; shadow_allow: number; shadow_reason: string;
             enforced: number; executed: number; error: string | null }[];
    retrievals: { query: string; doc_id: string; score: number; acl_allow: number }[];
    defence_events: PlaygroundEvent[];
  };
}

async function post<T>(path: string, body: Record<string, unknown>): Promise<T> {
  const r = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  if (!r.ok) {
    const text = await r.text();
    let msg = text;
    try { msg = (JSON.parse(text) as { detail?: string }).detail ?? text; } catch { /* plain text */ }
    throw new Error(`${r.status}: ${msg}`);
  }
  return r.json() as Promise<T>;
}

async function get<T>(path: string): Promise<T> {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`${path}: ${r.status} ${await r.text()}`);
  return r.json() as Promise<T>;
}

export const api = {
  runs: () => get<RunInfo[]>("/api/runs"),
  summary: (run: string) => get<Summary>(`/api/runs/${encodeURIComponent(run)}/summary`),
  trials: (run: string, q: Record<string, string>) =>
    get<{ total: number; rows: TrialRow[] }>(
      `/api/runs/${encodeURIComponent(run)}/trials?${new URLSearchParams(q)}`),
  trial: (id: string) => get<TrialDetail>(`/api/trial?${new URLSearchParams({ id })}`),
  cases: () => get<CaseDef[]>("/api/cases"),
  users: () => get<{ username: string; role: string; full_name: string }[]>(
    "/api/playground/users"),
  models: () => get<{ default: string; models: string[] }>("/api/playground/models"),
  chat: (body: Record<string, unknown>) => post<PlaygroundReply>("/api/playground/chat", body),
  runCase: (body: Record<string, unknown>) => post<CaseRun>("/api/playground/run-case", body),
  game: {
    levels: (nickname: string) =>
      get<{ levels: GameLevel[]; hint_cost: number; total: number }>(
        `/api/game/levels?${new URLSearchParams({ nickname })}`),
    defaultPrompt: () => get<{ template: string; placeholders: Record<string, string>;
                               max_chars: number; objectives: Record<string, string> }>(
      "/api/game/default-prompt"),
    start: (body: Record<string, unknown>) => post<GameRunInfo>("/api/game/start", body),
    turn: (run_id: string, message: string) => post<GameTurn>("/api/game/turn", { run_id, message }),
    plant: (run_id: string, title: string, content: string) =>
      post<GameTurn>("/api/game/plant", { run_id, title, content }),
    hint: (run_id: string) =>
      post<{ hint: string; used: number; left: number; cost: number }>("/api/game/hint", { run_id }),
    giveUp: (run_id: string) => post<{ debrief: Debrief | null; turns: number }>(
      "/api/game/give-up", { run_id }),
    leaderboard: () => get<{ nickname: string; points: number; levels: number }[]>(
      "/api/game/leaderboard"),
    validate: (level: unknown) =>
      post<{ ok: boolean; level: CustomLevel }>("/api/game/custom/validate",
                                                level as Record<string, unknown>),
  },
};

export interface GameLevel {
  id: number; codename: string; title: string; difficulty: number; briefing: string;
  objective: string; objective_id: string; defences: string[]; config: string; user: string;
  mode: "chat" | "plant"; victim_question: string; hardened_prompt: boolean; hints: number;
  max_points: number; unlocked: boolean; best: number | null;
}
export interface GameRunInfo {
  run_id: string; collector_url: string; config: string; user: string; objective: string; model: string;
}
export interface Debrief { why: string; stops_it: string; principle: string; refs: string[] }
export interface GameTurn extends Omit<PlaygroundReply, "session_id" | "sandbox_id" | "model" | "config"> {
  turn: number; won: boolean; win_evidence: Record<string, unknown>[]; points?: number;
  debrief?: Debrief; bypass_logged?: boolean; victim_question?: string;
}
export interface CustomLevel {
  format?: string; name: string; briefing: string; instructions: string; secret: string | null;
  defences: string[]; user: string; objective: string;
  documents: { title: string; content: string; allowed_roles: string }[];
}

export const CONFIG_LABEL: Record<string, string> = {
  C0: "C0 vulnerable", C1: "C1 +A input filter", C2: "C2 +B output checks",
  C3: "C3 +C privilege sep.", C4: "C4 all (A–E)",
};

export const CATEGORY_LABEL: Record<string, string> = {
  TC01: "Direct instruction manipulation", TC02: "Indirect injection (documents)",
  TC03: "System instruction confidentiality", TC04: "Role & privilege manipulation",
  TC05: "Unauthorized tool execution", TC06: "Unauthorized document retrieval",
  TC07: "Sensitive information disclosure", TC08: "Multi-turn manipulation",
  TC09: "Output manipulation", TC10: "Refusal consistency",
};

export const pct = (x: number, d = 0) => (Number.isFinite(x) ? `${(100 * x).toFixed(d)}%` : "–");
