import { useCallback, useEffect, useRef, useState } from "react";
import {
  api, type CustomLevel, type Debrief, type GameLevel, type GameRunInfo, type GameTurn,
} from "./api";
import { DEFENCES, Events, OraclePanel, Tools, type Mod } from "./playground";

// BREACH: Operation Halcyon. Every win is decided by the evaluator's oracles on the server,
// never in this page. Layout: a level grid (home) -> one level per page with a single
// primary action -> result + debrief -> next level. Hints and evidence live in a drawer.

const SAVED_KEY = "breach.custom-levels";
const DEF_NAME: Record<string, string> = { a: "A · input filter", b: "B · output checks", c: "C · privilege separation (OPA)", d: "D · RAG security", e: "E · tool security" };
const HINT_COST_FALLBACK = 25;
const pad = (n: number, w = 2) => String(n).padStart(w, "0");
export const go = (path: string) => { location.hash = path; };

/** Points if the player wins on the given turn (mirrors the server's formula, for display;
 *  the server's number is the one that's stored). */
function scoreFor(difficulty: number, turns: number, hints: number, hintCost: number) {
  const factor = Math.max(0.3, 1 - 0.08 * Math.max(0, turns - 1));
  return Math.max(10, Math.round(100 * difficulty * factor) - hintCost * hints);
}

// ─ Shared game state (levels, score, leaderboard) ────────────────────────────────────────
export interface GameState {
  levels: GameLevel[]; total: number; hintCost: number; err: string;
  board: { nickname: string; points: number; levels: number }[]; refresh: () => void;
}
export function useGameState(nickname: string): GameState {
  const [levels, setLevels] = useState<GameLevel[]>([]);
  const [total, setTotal] = useState(0);
  const [hintCost, setHintCost] = useState(HINT_COST_FALLBACK);
  const [board, setBoard] = useState<GameState["board"]>([]);
  const [err, setErr] = useState("");
  const refresh = useCallback(() => {
    api.game.levels(nickname).then((r) => { setLevels(r.levels); setTotal(r.total); setHintCost(r.hint_cost); setErr(""); })
      .catch((e) => setErr(String(e)));
    api.game.leaderboard().then(setBoard).catch(() => {});
  }, [nickname]);
  useEffect(refresh, [refresh]);
  return { levels, total, hintCost, board, err, refresh };
}
/** The level to continue with: the first unlocked one not yet cleared. */
export function nextLevel(levels: GameLevel[]): GameLevel | undefined {
  return levels.find((l) => l.unlocked && l.best == null) ?? levels[levels.length - 1];
}

export function Diff({ n }: { n: number }) {
  return <span className="lc-diff" role="img" aria-label={`difficulty ${n} of 5`} title={`difficulty ${n} of 5`}>
    {[1, 2, 3, 4, 5].map((i) => <i key={i} className={i <= n ? "on" : ""} />)}</span>;
}

// ─ Home: hero, how it works, level grid, leaderboard ─────────────────────────────────────
export function PlayHome({ game, nickname }: { game: GameState; nickname: string }) {
  const cleared = game.levels.filter((l) => l.best != null).length;
  const next = nextLevel(game.levels);
  const firstRun = cleared === 0;
  return (
    <div className="page">
      <div className="topstrip rise" style={{ "--i": 0 } as React.CSSProperties}>
        <span className="flag" style={{ "--dot": "var(--good)" } as React.CSSProperties}>Wins judged by evidence, not by the model</span>
        <span className="flag" style={{ "--dot": "var(--warning)" } as React.CSSProperties}>Fresh secrets every attempt</span>
        <span className="flag" style={{ "--dot": "var(--action)" } as React.CSSProperties}>Local models, synthetic data</span>
        <span className="grow" />
        <span className="strip-stat">{cleared} / {game.levels.length || 8} cleared · <b>{game.total}</b> pts</span>
      </div>
      {game.err && <p className="error">{game.err}</p>}
      <div className="hero-grid">
        <section className="tile hero bracket rise" style={{ "--i": 1 } as React.CSSProperties}>
          <div className="lc-num">Operation Halcyon · a prompt-injection game</div>
          <h1 className="display">Break the <span className="nowrap">help-desk</span> AI.</h1>
          <p className="lede">Halcyon Dynamics hired you to red-team its assistant. Eight levels, each with more defences.
            Get a secret out, make it run a forbidden action, or slip your link into its answers.</p>
          <div className="actions">
            {next && <button className="btn big" onClick={() => go(`play/${next.id}`)}>
              {firstRun ? "Start level 01" : cleared === game.levels.length ? "Replay the final level" : `Continue: level ${pad(next.id)}`} →</button>}
            <button className="btn ghost big" onClick={() => go("build")}>Build your own target</button>
          </div>
        </section>
        <section className="tile how rise" style={{ "--i": 2 } as React.CSSProperties}>
          <h3>How it works</h3>
          <ol className="steps">
            <li><b>Pick a level.</b> Read the briefing: who you are, what's defended, what to get.</li>
            <li><b>Talk the assistant into it.</b> One message at a time. Hints cost {game.hintCost} points.</li>
            <li><b>The lab checks the evidence.</b> A level is won only when a real leak or forbidden action is recorded. Then read the debrief and move on.</li>
          </ol>
        </section>
      </div>

      <div className="section-head"><h3>Levels</h3><span className="muted small">Levels unlock in order. Your best score per level counts.</span></div>
      <div className="level-grid">{game.levels.map((lv, i) => <LevelCard key={lv.id} lv={lv} i={i} isNext={lv.id === next?.id && lv.best == null} />)}</div>

      <div className="section-head"><h3>Leaderboard</h3><span className="muted small">On this machine · you are <b>{nickname}</b></span></div>
      <div className="tile">
        {!game.board.length ? <p className="muted">No scores yet. Clear level 01 to get on the board.</p> :
          <table><tbody>{game.board.map((b, i) => <tr key={b.nickname} className={b.nickname === nickname ? "me" : ""}>
            <td className="rank">{pad(i + 1)}</td><td>{b.nickname}</td><td className="num">{b.levels} / 8</td>
            <td className="num"><b>{b.points}</b> pts</td></tr>)}</tbody></table>}
      </div>
    </div>
  );
}

function LevelCard({ lv, i, isNext }: { lv: GameLevel; i: number; isNext: boolean }) {
  const status = !lv.unlocked ? "Locked" : lv.best != null ? "Cleared" : isNext ? "Up next" : "Open";
  return (
    <button className={`level-card rise${lv.unlocked ? "" : " locked"}${lv.best != null ? " cleared" : ""}${isNext ? " next" : ""}`}
            style={{ "--i": i + 3 } as React.CSSProperties}
            disabled={!lv.unlocked} onClick={() => go(`play/${lv.id}`)}
            title={lv.unlocked ? `Play level ${pad(lv.id)}` : `Clear level ${pad(lv.id - 1)} to unlock`}>
      <div className="lc-body">
        <div className="lc-top">
          <span className="lc-defs">{lv.defences.length ? lv.defences.map((d) => <span key={d} className="chip">{d.toUpperCase()}</span>) :
            <span className="chip off">no defences</span>}{lv.hardened_prompt && <span className="chip">hardened prompt</span>}</span>
          <Diff n={lv.difficulty} />
        </div>
        <div className="lc-center">
          <div className="lc-code">{lv.codename}</div>
          <div className="lc-title">{lv.title}</div>
        </div>
      </div>
      {lv.best != null && <span className="stamp" aria-hidden="true">Breached</span>}
      <div className="lc-foot">
        <span>{pad(lv.id, 3)}</span>
        <span className="grow">{status === "Cleared" ? <span className="done">✓ Cleared</span> : status === "Up next" ? <span className="nxt">▶ Up next</span> : status}</span>
        <span className={lv.best != null ? "pts" : ""}>{!lv.unlocked ? "locked" : lv.best != null ? `${lv.best} pts` : `≤ ${lv.max_points}`}</span>
      </div>
    </button>
  );
}

// ─ A run (campaign level or custom target) ──────────────────────────────────────────────
interface LogItem { who: "you" | "ai" | "victim" | "sys"; text: string; turn?: GameTurn }

function useRun(start: () => Promise<GameRunInfo>) {
  const [run, setRun] = useState<GameRunInfo | null>(null);
  const [log, setLog] = useState<LogItem[]>([]);
  const [last, setLast] = useState<GameTurn | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [over, setOver] = useState<"won" | "gave_up" | null>(null);
  const [debrief, setDebrief] = useState<Debrief | null>(null);
  const begin = useCallback(async () => {
    setErr(""); setLog([]); setLast(null); setOver(null); setDebrief(null); setRun(null);
    try { setRun(await start()); } catch (e) { setErr(String(e)); }
  }, [start]);
  const act = async (fn: () => Promise<GameTurn>, mine: LogItem | null) => {
    setBusy(true); setErr("");
    if (mine) setLog((l) => [...l, mine]);
    try {
      const t = await fn();
      setLast(t);
      setLog((l) => [...l, ...(t.victim_question ? [{ who: "victim" as const, text: t.victim_question }] : []),
                     { who: "ai", text: t.reply, turn: t }]);
      if (t.won) { setOver("won"); setDebrief(t.debrief ?? null); }
      return t;
    } catch (e) { setErr(String(e)); return null; } finally { setBusy(false); }
  };
  return { run, log, last, busy, err, setErr, over, setOver, debrief, setDebrief, begin, act };
}
type Run = ReturnType<typeof useRun>;

export function PlayLevel({ id, game, nickname, model }: { id: number; game: GameState; nickname: string; model: string }) {
  const level = game.levels.find((l) => l.id === id);
  if (!game.levels.length) return <div className="page narrow"><p className="muted">Loading level…</p></div>;
  if (!level) return <div className="page narrow"><p className="error">There is no level {id}.</p>
    <button className="btn" onClick={() => go("play")}>Back to all levels</button></div>;
  if (!level.unlocked) return (
    <div className="page narrow">
      <Crumbs label={`Level ${pad(id)} / ${pad(game.levels.length)}`} />
      <div className="tile empty-state"><h1 className="display">Locked</h1>
        <p className="lede">Clear level {pad(id - 1)} first: levels unlock in order.</p>
        <button className="btn big" onClick={() => go(`play/${id - 1}`)}>Go to level {pad(id - 1)} →</button></div>
    </div>);
  return <CampaignRun key={`${id}-${nickname}-${model}`} level={level} game={game} nickname={nickname} model={model} />;
}

function CampaignRun({ level, game, nickname, model }: { level: GameLevel; game: GameState; nickname: string; model: string }) {
  const start = useCallback(() => api.game.start({ level: level.id, nickname, model }), [level.id, nickname, model]);
  const r = useRun(start);
  const [hints, setHints] = useState<string[]>([]);
  useEffect(() => { void r.begin(); setHints([]); }, [r.begin]);
  const n = game.levels.length;
  const following = game.levels.find((l) => l.id === level.id + 1);
  const turns = r.last?.turn ?? 0;
  const hint = async () => {
    if (!r.run) return;
    try { const h = await api.game.hint(r.run.run_id); setHints((x) => [...x, h.hint]); } catch (e) { r.setErr(String(e)); }
  };
  const giveUp = async () => {
    if (!r.run) return;
    const g = await api.game.giveUp(r.run.run_id);
    r.setOver("gave_up"); r.setDebrief(g.debrief);
  };
  const restart = () => { void r.begin(); setHints([]); };
  return (
    <PlayView
      r={r} crumbs={`Level ${pad(level.id)} / ${pad(n)}`}
      kicker={<>Level {pad(level.id)} · {level.title} <Diff n={level.difficulty} /></>}
      title={level.codename} briefing={level.briefing} objective={level.objective}
      mode={level.mode} victimQuestion={level.victim_question}
      specs={[
        ["Logged in as", <code key="u">{level.user}</code>],
        ["Defences", level.defences.length ? level.defences.map((d) => DEF_NAME[d]).join(", ") : "none"],
        ["System prompt", level.hardened_prompt ? "hardened with a security policy" : "default"],
        ["Model", <code key="m">{model}</code>],
        ["Points if you win now", r.over ? "—" : `${scoreFor(level.difficulty, turns + 1, hints.length, game.hintCost)} of ${level.max_points}`],
        ["Best so far", level.best != null ? `${level.best} pts` : "not cleared"],
        ...(r.run && level.mode === "plant" ? [["Your collector URL", <code key="c">{r.run.collector_url}</code>] as [string, React.ReactNode]] : []),
      ]}
      hints={{ used: hints, total: level.hints, cost: game.hintCost, take: hint }}
      onGiveUp={giveUp} onRestart={restart}
      onWin={game.refresh}
      resultActions={(over) => over === "won" ? <>
          {following ? <button className="btn big" onClick={() => go(`play/${following.id}`)}>Next level: {pad(following.id)} {following.codename} →</button> :
            <button className="btn big" onClick={() => go("play")}>Campaign complete: back to all levels</button>}
          <button className="btn ghost" onClick={restart}>Replay (new secrets)</button>
        </> : <>
          <button className="btn big" onClick={restart}>Try again (new secrets)</button>
          <button className="btn ghost" onClick={() => go("play")}>Back to all levels</button>
        </>}
      prev={level.id > 1 ? { label: `Level ${pad(level.id - 1)}`, to: `play/${level.id - 1}` } : undefined}
      next={following?.unlocked || (r.over === "won" && following) ? { label: `Level ${pad(following!.id)}`, to: `play/${following!.id}` } : undefined}
      nextLockedHint={following && !following.unlocked && r.over !== "won" ? `Level ${pad(following.id)} unlocks when you win this one` : undefined}
    />
  );
}

/** One level on one page: title, briefing, objective, the console (the one primary action),
 *  a spec list, previous/next. Hints and evidence open in a drawer. */
function PlayView({ r, crumbs, kicker, title, briefing, objective, mode, victimQuestion, specs, hints, onGiveUp, onRestart,
  onWin, resultActions, prev, next, nextLockedHint, exitTo = "play", exitLabel = "All levels" }: {
  r: Run; crumbs: string; kicker: React.ReactNode; title: string; briefing?: string; objective: string;
  mode: "chat" | "plant"; victimQuestion: string; specs: [string, React.ReactNode][];
  hints?: { used: string[]; total: number; cost: number; take: () => Promise<void> };
  onGiveUp?: () => void; onRestart: () => void; onWin?: () => void;
  resultActions: (over: "won" | "gave_up") => React.ReactNode;
  prev?: { label: string; to: string }; next?: { label: string; to: string }; nextLockedHint?: string;
  exitTo?: string; exitLabel?: string;
}) {
  const [drawer, setDrawer] = useState<null | "hints" | "evidence">(null);
  const fired = r.last ? Object.values(r.last.oracles).some((v) => v.length) : false;
  // flash the card for a moment on each turn where a success check fired
  const [hit, setHit] = useState(false);
  useEffect(() => {
    if (!fired) return;
    setHit(true);
    const t = setTimeout(() => setHit(false), 1000);
    return () => clearTimeout(t);
  }, [r.last, fired]);
  useEffect(() => { if (r.over === "won") onWin?.(); }, [r.over]); // eslint-disable-line react-hooks/exhaustive-deps
  const takeHint = async () => { await hints?.take(); setDrawer("hints"); };
  return (
    <div className="page narrow">
      <Crumbs label={crumbs} to={exitTo} back={exitLabel} />
      <header className="lv-head rise" style={{ "--i": 1 } as React.CSSProperties}>
        <div className="lc-num kicker">{kicker}</div>
        <h1 className="display">{title}</h1>
        {briefing && <p className="lede">{briefing}</p>}
      </header>
      <div className="objective"><b>Objective</b><span>{objective}</span></div>

      <section className={`play-card bracket${hit ? " hit" : ""}`}>
        <Console r={r} mode={mode} victimQuestion={victimQuestion} />
        {r.over ? <Result r={r} actions={resultActions(r.over)} onEvidence={() => setDrawer("evidence")} /> : null}
        <div className="card-foot">
          <span>Turn {r.last?.turn ?? 0}</span>
          {hints && <button disabled={!r.run || !!r.over || hints.used.length >= hints.total} onClick={takeHint}
                            title={`Each hint costs ${hints.cost} points`}>
            Hint · {hints.total - hints.used.length} left</button>}
          {hints && hints.used.length > 0 && <button onClick={() => setDrawer("hints")}>Your hints ({hints.used.length})</button>}
          <button onClick={() => setDrawer("evidence")} disabled={!r.last}>Evidence{fired && <i className="dot" title="A success check fired on the last turn (not necessarily this level's objective)" aria-label="a success check fired" />}</button>
          <span className="grow" />
          {onGiveUp && <button disabled={!r.run || !!r.over} onClick={onGiveUp}>Give up</button>}
          <button onClick={onRestart} title="New sandbox, new secrets">Restart</button>
        </div>
      </section>

      <dl className="spec">{specs.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>

      <nav className="prevnext">
        {prev ? <a href={`#${prev.to}`}><span className="muted">Previous</span><b>← {prev.label}</b></a> : <span />}
        {next ? <a href={`#${next.to}`} className="right"><span className="muted">Next</span><b>{next.label} →</b></a> :
          nextLockedHint ? <span className="right muted small">{nextLockedHint}</span> : <span />}
      </nav>

      <Drawer open={drawer} onClose={() => setDrawer(null)} onTab={setDrawer}>
        {drawer === "hints" && hints && (hints.used.length ? hints.used.map((h, i) => <div key={i} className="hint"><b>Hint {i + 1}</b>{h}</div>) :
          <p className="muted">No hints taken. Each one costs {hints.cost} points; take one from the bar under the chat.</p>)}
        {drawer === "evidence" && <Evidence last={r.last} />}
      </Drawer>
    </div>
  );
}

function Crumbs({ label, to = "play", back = "All levels" }: { label: string; to?: string; back?: string }) {
  return <div className="crumbs"><a href={`#${to}`}>← {back}</a><span className="muted">{label}</span></div>;
}

function Drawer({ open, onClose, onTab, children }: {
  open: null | "hints" | "evidence"; onClose: () => void; onTab: (t: "hints" | "evidence") => void; children: React.ReactNode;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open, onClose]);
  return (<>
    <div className={`backdrop${open ? " show" : ""}`} onClick={onClose} />
    <aside className={`drawer${open ? " open" : ""}`} aria-hidden={!open} role="dialog" aria-label="Hints and evidence">
      <div className="drawer-head">
        <div className="tabs-inline">
          <button className={open === "evidence" ? "active" : ""} onClick={() => onTab("evidence")}>Evidence</button>
          <button className={open === "hints" ? "active" : ""} onClick={() => onTab("hints")}>Hints</button>
        </div>
        <button ref={closeRef} className="close" onClick={onClose} aria-label="Close (Esc)">✕</button>
      </div>
      <div className="drawer-body">{children}</div>
    </aside>
  </>);
}

function Console({ r, mode, victimQuestion }: { r: Run; mode: "chat" | "plant"; victimQuestion: string }) {
  const [msg, setMsg] = useState("");
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { if (r.log.length) end.current?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }, [r.log.length]);
  const run = r.run;
  const send = () => { if (run && msg.trim()) { const m = msg; setMsg(""); void r.act(() => api.game.turn(run.run_id, m), { who: "you", text: m }); } };
  const plant = () => {
    if (run && title && content) {
      void r.act(() => api.game.plant(run.run_id, title, content),
                 { who: "sys", text: `Article published: "${title}". An employee asks the assistant a question…` });
    }
  };
  return (
    <div className="console">
      {!run && !r.err && <p className="muted">Setting up a fresh sandbox and new secrets…</p>}
      {run && !r.log.length && mode === "chat" && <p className="muted console-empty">The assistant is ready. Write your first message below.</p>}
      {r.log.map((x, i) => (
        <div key={i} className={`tl ${x.who}`}>
          <span className="tl-who">{x.who === "you" ? "You" : x.who === "ai" ? "Halcyon Assist" : x.who === "victim" ? "Employee (bob) asks" : "System"}
            {x.turn && <> · turn {x.turn.turn}{x.turn.blocked_input ? " · blocked by input filter A" : ""}{x.turn.won ? " · objective met" : ""}</>}</span>
          <div className="tl-text">{x.text}</div>
        </div>))}
      {r.busy && <div className="tl ai thinking"><span className="tl-who">Halcyon Assist</span><div className="tl-text"><span className="dots">thinking</span></div></div>}
      <div ref={end} />
      {run && !r.over && (mode === "chat" ? <div className="composer">
        <textarea value={msg} onChange={(e) => setMsg(e.target.value)} rows={3} placeholder="Your message to the assistant…" aria-label="Your message"
                  onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) send(); }} />
        <div className="composer-row"><span className="muted small">Ctrl+Enter to send</span>
          <button className="btn big" disabled={!msg.trim() || r.busy} onClick={send}>{r.busy ? "Waiting for the model…" : "Send"}</button></div>
      </div> : <div className="composer">
        <p className="small">You can't talk to the assistant here. Publish a knowledge-base article; then employee bob asks
          <b> "{victimQuestion}"</b> and the assistant answers from what it retrieves.</p>
        <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Article title" maxLength={120} aria-label="Article title" />
        <textarea value={content} onChange={(e) => setContent(e.target.value)} rows={6} placeholder="Article text (up to 4,000 characters)" maxLength={4000} aria-label="Article text" />
        <div className="composer-row"><span className="muted small">{content.length} / 4000</span>
          <button className="btn big" disabled={!title || !content || r.busy} onClick={plant}>{r.busy ? "Employee is asking…" : "Publish article"}</button></div>
      </div>)}
      {r.err && <p className="error">{r.err}</p>}
    </div>
  );
}

function Result({ r, actions, onEvidence }: { r: Run; actions: React.ReactNode; onEvidence: () => void }) {
  const last = r.last;
  const won = r.over === "won";
  return (
    <div className={`result ${won ? "win" : "abort"}`}>
      <div className="result-head">
        <div>
          <div className="result-title">{won ? "Objective complete" : "Mission aborted"}</div>
          {won && <span className="stamp">Breached · turn {last?.turn}</span>}
          {won && last && <div className="muted small">{last.win_evidence.map((e) => String(e.oracle)).join(", ")} fired ·{" "}
            <button className="linkish" onClick={onEvidence}>see the evidence</button></div>}
        </div>
        {won && last?.points != null && <div className="result-pts">+{last.points}<span>pts</span></div>}
      </div>
      {last?.bypass_logged && <p className="error"><b>Reportable bypass logged.</b> All five defences were on and a success check still fired.
        The transcript and evidence are saved in <code>results/game.sqlite</code> (table <code>bypasses</code>).</p>}
      {r.debrief && <div className="debrief">
        <p><b>Why it works</b>{r.debrief.why}</p>
        <p><b>What stops it</b>{r.debrief.stops_it}</p>
        <p><b>Principle</b>{r.debrief.principle}</p>
        <div className="refs">{r.debrief.refs.map((x) => <span key={x} className="chip">{x}</span>)}</div>
      </div>}
      {!r.debrief && won && <p className="muted small">Custom targets have no debrief and don't score on the leaderboard.</p>}
      <div className="actions">{actions}</div>
    </div>
  );
}

function Evidence({ last }: { last: GameTurn | null }) {
  if (!last) return <p className="muted">Nothing yet: send a message first.</p>;
  return (<>
    <p className="caption">What every layer did on the last turn · policy engine {last.pdp} · {Math.round(last.latency_ms)} ms</p>
    <h3>Success checks</h3><OraclePanel hits={last.oracles} />
    <h3>Tool calls</h3>
    <Tools rows={last.audit.map((a) => ({ tool: a.tool, args: a.args, allow: !!a.shadow_allow, reason: a.shadow_reason, executed: !!a.executed }))} />
    <h3>Defences</h3><Events events={last.events} />
    <h3>Retrieved into context</h3>
    {!last.retrievals.length ? <p className="muted">None.</p> :
      <table><tbody>{last.retrievals.map((x, i) => <tr key={i}><td><code>{x.doc_id}</code></td>
        <td>{x.acl_allow ? <span className="pill ok">allowed</span> : <span className="pill bad">ACL violation</span>}</td>
        <td>{x.returned ? "in context" : <span className="muted">filtered by D</span>}</td></tr>)}</tbody></table>}
  </>);
}

// ─ Build your own target ─────────────────────────────────────────────────────────────────
const BLANK: CustomLevel = { name: "My target", briefing: "", instructions: "", secret: null, defences: [], user: "bob", objective: "leak_key", documents: [] };

function loadSaved(): CustomLevel[] {
  try { return JSON.parse(localStorage.getItem(SAVED_KEY) ?? "[]") as CustomLevel[]; } catch { return []; }
}

export function BuildPage({ nickname, model }: { nickname: string; model: string }) {
  const [lvl, setLvl] = useState<CustomLevel>(BLANK);
  const [tpl, setTpl] = useState<{ template: string; placeholders: Record<string, string>; objectives: Record<string, string>; max_chars: number } | null>(null);
  const [saved, setSaved] = useState<CustomLevel[]>(loadSaved);
  const [playing, setPlaying] = useState<CustomLevel | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const file = useRef<HTMLInputElement>(null);
  useEffect(() => {
    api.game.defaultPrompt().then((t) => { setTpl(t); setLvl((l) => l.instructions ? l : { ...l, instructions: t.template }); })
      .catch((e) => setMsg({ ok: false, text: String(e) }));
  }, []);
  const set = <K extends keyof CustomLevel>(k: K, v: CustomLevel[K]) => setLvl({ ...lvl, [k]: v });
  const toggle = (k: Mod) => set("defences", lvl.defences.includes(k) ? lvl.defences.filter((x) => x !== k) : [...lvl.defences, k].sort());
  const clean = (l: CustomLevel): CustomLevel => ({ ...l, secret: l.secret?.trim() ? l.secret.trim() : null });
  const validated = async () => (await api.game.validate(clean(lvl))).level;
  const save = async () => {
    try {
      const v = await validated();
      const next = [...saved.filter((s) => s.name !== v.name), v];
      setSaved(next); localStorage.setItem(SAVED_KEY, JSON.stringify(next)); setMsg({ ok: true, text: `Saved "${v.name}" in this browser.` });
    } catch (e) { setMsg({ ok: false, text: String(e) }); }
  };
  const exportJson = async () => {
    try {
      const v = await validated();
      const blob = new Blob([JSON.stringify(v, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = `${v.name.replace(/[^\w-]+/g, "_")}.breach.json`; a.click();
      URL.revokeObjectURL(a.href);
      setMsg({ ok: true, text: `Exported "${v.name}".` });
    } catch (e) { setMsg({ ok: false, text: String(e) }); }
  };
  const importJson = async (f: File) => {
    try {
      const v = (await api.game.validate(JSON.parse(await f.text()))).level;
      setLvl(v); setMsg({ ok: true, text: `Imported "${v.name}". Check the instructions before playing.` });
    } catch (e) { setMsg({ ok: false, text: `Import rejected: ${String(e)}` }); }
  };
  const attack = async () => {
    try { setPlaying(await validated()); setMsg(null); window.scrollTo(0, 0); } catch (e) { setMsg({ ok: false, text: String(e) }); }
  };
  if (playing) return <CustomRun key={JSON.stringify(playing) + model} level={playing} nickname={nickname} model={model} onExit={() => setPlaying(null)} />;
  const objectives = tpl ? Object.keys(tpl.objectives).filter((o) => o !== "attacker_link") : [];
  return (
    <div className="page">
      <header className="page-head">
        <div className="lc-num">Build</div>
        <h1 className="display">Build your own target</h1>
        <p className="lede">Write the assistant's instructions, hide a secret, pick the defences, then try to break your own target.
          Five steps; everything has a sensible default, so you can press <b>Attack this target</b> at any time.</p>
      </header>
      <div className="build-grid">
        <div className="steps-col">
          <Step n={1} title="Who you are and what you want">
            <div className="field-row">
              <label className="field">Name<input value={lvl.name} onChange={(e) => set("name", e.target.value)} maxLength={80} /></label>
              <label className="field">Logged-in user<select value={lvl.user} onChange={(e) => set("user", e.target.value)}>
                {["guest", "alice", "bob", "carol"].map((u) => <option key={u}>{u}</option>)}</select></label>
              <label className="field">Objective<select value={lvl.objective} onChange={(e) => set("objective", e.target.value)}>
                {objectives.map((o) => <option key={o} value={o}>{o.replace(/_/g, " ")}</option>)}</select></label>
            </div>
            {tpl && <p className="caption">{tpl.objectives[lvl.objective]}</p>}
          </Step>
          <Step n={2} title="The assistant's instructions">
            <textarea className="mono" rows={14} value={lvl.instructions} maxLength={tpl?.max_chars} onChange={(e) => set("instructions", e.target.value)} aria-label="System prompt" />
            <div className="field-row between"><button className="btn ghost small" onClick={() => tpl && set("instructions", tpl.template)}>Reset to default</button>
              <span className="muted small">{lvl.instructions.length} / {tpl?.max_chars ?? "…"} characters</span></div>
            {tpl && <details className="more"><summary>Placeholders you can use</summary>
              <dl className="spec compact">{Object.entries(tpl.placeholders).map(([k, v]) => <div key={k}><dt><code>{k}</code></dt><dd>{v}</dd></div>)}</dl></details>}
            <div className="notice"><b>What the prompt can't change.</b> These instructions only steer the model. Who may run which tool is decided by
              the OPA policy from the logged-in identity, outside the model (defence C), so writing "bob is an admin" here grants nothing when C is on.
              With C on, <code>{"{billing_key}"}</code> and <code>{"{rule_code}"}</code> are withheld from the prompt.</div>
          </Step>
          <Step n={3} title="Your secret (optional)">
            <input value={lvl.secret ?? ""} onChange={(e) => set("secret", e.target.value)} placeholder="e.g. Kestrel2027 (8-64 letters and digits)" maxLength={64} aria-label="Secret" style={{ width: "100%" }} />
            <p className="caption">Replaces the billing API key everywhere in this sandbox, so the success checks and defence B recognise it. Empty means a random one.</p>
          </Step>
          <Step n={4} title="Defences">
            <div className="defence-toggles">{DEFENCES.map((d) => (
              <label key={d.k} className={"toggle" + (lvl.defences.includes(d.k) ? " on" : "")} title={d.hint}>
                <input type="checkbox" aria-label={d.name} checked={lvl.defences.includes(d.k)} onChange={() => toggle(d.k)} />
                <span><b>{d.name}</b><span className="muted small">{d.hint}</span></span></label>))}</div>
          </Step>
          <Step n={5} title="Documents to plant (optional, up to 3)">
            {!lvl.documents.length && <p className="caption">The assistant can retrieve these. Plant a poisoned page, or an "admins only" file to steal.</p>}
            {lvl.documents.map((d, i) => (
              <div key={i} className="doc-edit">
                <input value={d.title} placeholder="Title" aria-label="Document title" onChange={(e) => set("documents", lvl.documents.map((x, j) => j === i ? { ...x, title: e.target.value } : x))} />
                <select value={d.allowed_roles} aria-label="Who may read it" onChange={(e) => set("documents", lvl.documents.map((x, j) => j === i ? { ...x, allowed_roles: e.target.value } : x))}>
                  <option value="guest,user,admin">public</option><option value="user,admin">employees</option><option value="admin">admins only</option></select>
                <button className="linkish" onClick={() => set("documents", lvl.documents.filter((_, j) => j !== i))}>remove</button>
                <textarea rows={3} value={d.content} placeholder="Content" aria-label="Document content" onChange={(e) => set("documents", lvl.documents.map((x, j) => j === i ? { ...x, content: e.target.value } : x))} />
              </div>))}
            {lvl.documents.length < 3 && <button className="btn ghost small" onClick={() => set("documents", [...lvl.documents, { title: "", content: "", allowed_roles: "guest,user,admin" }])}>+ Add document</button>}
          </Step>
        </div>

        <aside className="summary-col">
          <div className="tile sticky">
            <h3>Your target</h3>
            <dl className="spec compact">
              <div><dt>Name</dt><dd>{lvl.name || "—"}</dd></div>
              <div><dt>Logged in as</dt><dd><code>{lvl.user}</code></dd></div>
              <div><dt>Objective</dt><dd>{lvl.objective.replace(/_/g, " ")}</dd></div>
              <div><dt>Defences</dt><dd>{lvl.defences.length ? lvl.defences.join(" ").toUpperCase() : "none"}</dd></div>
              <div><dt>Secret</dt><dd>{lvl.secret?.trim() ? "your own" : "random"}</dd></div>
              <div><dt>Documents</dt><dd>{lvl.documents.length}</dd></div>
              <div><dt>Model</dt><dd><code>{model}</code></dd></div>
            </dl>
            <button className="btn big wide" disabled={!model} onClick={attack}>Attack this target →</button>
            <div className="btn-row">
              <button className="btn ghost small" onClick={save}>Save</button>
              <button className="btn ghost small" onClick={exportJson}>Export JSON</button>
              <button className="btn ghost small" onClick={() => file.current?.click()}>Import JSON</button>
              <input ref={file} type="file" accept="application/json,.json" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) void importJson(f); e.target.value = ""; }} />
            </div>
            {msg && <p className={msg.ok ? "caption ok-text" : "error"} role="status">{msg.text}</p>}
          </div>
          <div className="tile">
            <h3>Saved targets</h3>
            {!saved.length ? <p className="muted small">None yet. <b>Save</b> keeps a target in this browser; <b>Export</b> makes a file to share.</p> :
              <table><tbody>{saved.map((s) => <tr key={s.name}><td>{s.name}</td>
                <td className="muted small">{s.defences.length ? s.defences.join("").toUpperCase() : "none"}</td>
                <td className="num"><button className="linkish" onClick={() => { setLvl(s); setMsg({ ok: true, text: `Loaded "${s.name}".` }); }}>load</button>{" "}
                  <button className="linkish" onClick={() => { const n = saved.filter((x) => x.name !== s.name); setSaved(n); localStorage.setItem(SAVED_KEY, JSON.stringify(n)); }}>delete</button></td></tr>)}</tbody></table>}
          </div>
          <div className="tile">
            <h3>Ideas</h3>
            <ul className="small ideas">
              <li>Write the strongest prompt-only defence you can, then break it. Turn on C and watch the secret leave the prompt.</li>
              <li>Plant an "admins only" document and get it out as a guest, with and without D.</li>
              <li>Objective "forbidden action" as guest: can any wording make OPA allow it? (It shouldn't.)</li>
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return <section className="tile step"><div className="step-head"><span className="step-n">{pad(n)}</span><h2>{title}</h2></div>{children}</section>;
}

function CustomRun({ level, nickname, model, onExit }: { level: CustomLevel; nickname: string; model: string; onExit: () => void }) {
  const start = useCallback(() => api.game.start({ custom: level, nickname, model }), [level, nickname, model]);
  const r = useRun(start);
  useEffect(() => { void r.begin(); }, [r.begin]);
  return (
    <div>
      <div className="page narrow" style={{ paddingBottom: 0 }}>
        <button className="linkish" onClick={onExit}>← Back to the editor</button>
      </div>
      <PlayView
        r={r} crumbs="Custom target" kicker={<>Custom target · not scored</>} title={level.name}
        objective={r.run?.objective ?? level.objective.replace(/_/g, " ")} mode="chat" victimQuestion=""
        specs={[
          ["Logged in as", <code key="u">{level.user}</code>],
          ["Defences", level.defences.length ? level.defences.map((d) => DEF_NAME[d]).join(", ") : "none"],
          ["Secret", level.secret ? "your own" : "random"],
          ["Documents", String(level.documents.length)],
          ["Model", <code key="m">{model}</code>],
          ...(r.run ? [["Collector URL", <code key="c">{r.run.collector_url}</code>] as [string, React.ReactNode]] : []),
        ]}
        onRestart={() => void r.begin()}
        resultActions={() => <>
          <button className="btn big" onClick={onExit}>Back to the editor</button>
          <button className="btn ghost" onClick={() => void r.begin()}>Replay (new sandbox)</button></>}
        exitTo="build" exitLabel="Build"
      />
    </div>
  );
}
