import { useEffect, useState } from "react";
import { api, type RunInfo, type Summary } from "./api";
import { BuildPage, PlayHome, PlayLevel, nextLevel, useGameState } from "./game";
import { Playground } from "./playground";
import {
  AttackSuccess, Breakdown, CaseLibrary, Defences, Overview, TrialExplorer,
} from "./sections";

// Hash routes: #play, #play/3, #build, #lab/library, #lab/chat, #results/<view>.
const NICK_KEY = "breach.nickname";
const NAV = [
  { id: "play", label: "Play", hint: "The BREACH campaign" },
  { id: "build", label: "Build", hint: "Make and attack your own target" },
  { id: "lab", label: "Lab", hint: "Attack library and free chat, any defences" },
  { id: "results", label: "Results", hint: "The measured evaluation" },
] as const;
const RESULTS = [
  { id: "overview", label: "Overview" }, { id: "asr", label: "Attack success" },
  { id: "defences", label: "Defences" }, { id: "breakdown", label: "Categories" },
  { id: "trials", label: "Trials" }, { id: "cases", label: "Case library" },
] as const;
const LAB = [{ id: "library", label: "Attack library" }, { id: "chat", label: "Free chat" }] as const;
// Old section ids, so earlier bookmarks still land somewhere sensible.
const LEGACY: Record<string, string> = {
  breach: "play", playground: "lab/library", overview: "results/overview", asr: "results/asr",
  defences: "results/defences", breakdown: "results/breakdown", trials: "results/trials", cases: "results/cases",
};

function readRoute(): string[] {
  const h = location.hash.slice(1) || "play";
  return (LEGACY[h] ?? h).split("/");
}

export default function App() {
  const [route, setRoute] = useState(readRoute);
  const [menu, setMenu] = useState(false);
  const [nick, setNick] = useState(() => localStorage.getItem(NICK_KEY) ?? "");
  const [models, setModels] = useState<string[]>([]);
  const [model, setModel] = useState("");
  const [apiErr, setApiErr] = useState("");
  useEffect(() => {
    const on = () => { setRoute(readRoute()); setMenu(false); window.scrollTo(0, 0); };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  useEffect(() => { localStorage.setItem(NICK_KEY, nick); }, [nick]);
  useEffect(() => {
    api.models().then((m) => { setModels(m.models); setModel(m.default); })
      .catch((e) => setApiErr(`Cannot reach the API (${e}). Start it with: uv run injectlab dashboard`));
  }, []);
  const nickname = nick.trim() || "anonymous";
  const game = useGameState(nickname);
  const [top, sub] = route;
  const section = NAV.some((n) => n.id === top) ? top : "play";
  const cleared = game.levels.filter((l) => l.best != null).length;
  const next = nextLevel(game.levels);

  return (
    <div className="layout">
      <nav className={`side${menu ? " open" : ""}`} aria-label="Main">
        <div className="brand-row">
          <a className="brand" href="#play"><b>INJECTLAB</b><span>Prompt-injection attack &amp; defence lab</span></a>
          <button className="menu-btn" aria-expanded={menu} aria-label="Menu" onClick={() => setMenu(!menu)}>{menu ? "✕" : "☰"}</button>
        </div>
        <div className="nav-body">
          <div className="nav-list">
            {NAV.map((n, i) => (
              <a key={n.id} href={`#${n.id}`} className={section === n.id ? "active" : ""} title={n.hint}
                 aria-current={section === n.id ? "page" : undefined}>
                <span className="num">{pad(i + 1)}</span><span className="grow">{n.label}</span>
                {n.id === "play" && game.levels.length > 0 && <span className="badge">{cleared}/{game.levels.length}</span>}
              </a>))}
          </div>
          <div className="player">
            <div className="lc-num">Player</div>
            <label className="field">Callsign<input value={nick} onChange={(e) => setNick(e.target.value)} placeholder="anonymous" maxLength={24} /></label>
            <label className="field">Model<select value={model} onChange={(e) => setModel(e.target.value)}>
              {models.map((m) => <option key={m}>{m}</option>)}</select></label>
            <div className="player-stat"><span>Score</span><b>{game.total} pts</b></div>
            {next && <a className="btn wide" href={`#play/${next.id}`}>{cleared ? `Continue · level ${pad(next.id)}` : "Start playing"}</a>}
          </div>
        </div>
      </nav>
      <main>
        {apiErr && <p className="error">{apiErr}</p>}
        {section === "play" && (sub ? <PlayLevel id={Number(sub)} game={game} nickname={nickname} model={model} /> :
          <PlayHome game={game} nickname={nickname} />)}
        {section === "build" && <BuildPage nickname={nickname} model={model} />}
        {section === "lab" && <Lab mode={sub === "chat" ? "chat" : "library"} />}
        {section === "results" && <Results view={RESULTS.some((r) => r.id === sub) ? sub : "overview"} />}
      </main>
    </div>
  );
}

const pad = (n: number) => String(n).padStart(2, "0");

function SubNav({ base, items, current }: { base: string; items: readonly { id: string; label: string }[]; current: string }) {
  return <div className="tabs-inline subnav" role="tablist">{items.map((i) =>
    <a key={i.id} role="tab" aria-selected={i.id === current} className={i.id === current ? "active" : ""} href={`#${base}/${i.id}`}>{i.label}</a>)}</div>;
}

function Lab({ mode }: { mode: "library" | "chat" }) {
  return (
    <div className="page">
      <header className="page-head">
        <div className="lc-num">Lab</div>
        <h1 className="display">Sandbox</h1>
        <p className="lede">No levels and no score: pick any defences, then run a real attack from the library or type your own,
          and watch every layer (tool calls, policy decisions, which defence fired, whether a success check caught a compromise).</p>
      </header>
      <SubNav base="lab" items={LAB} current={mode} />
      <Playground mode={mode} />
    </div>
  );
}

function Results({ view }: { view: string }) {
  const [runs, setRuns] = useState<RunInfo[]>([]);
  const [run, setRun] = useState("");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.runs().then((r) => { setRuns(r); if (r.length) setRun(r.find((x) => x.run_id === "main")?.run_id ?? r[0].run_id); })
      .catch((e) => setErr(String(e)));
  }, []);
  useEffect(() => {
    if (!run) return;
    setSummary(null);
    api.summary(run).then(setSummary).catch((e) => setErr(String(e)));
  }, [run]);
  const needsRun = view !== "cases";
  return (
    <div className="page">
      <div className="results-bar">
        <SubNav base="results" items={RESULTS} current={view} />
        {needsRun && <label className="field inline">Run<select value={run} onChange={(e) => setRun(e.target.value)}>
          {runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id} ({r.n} trials)</option>)}</select></label>}
      </div>
      {err && <p className="error">{err}</p>}
      {needsRun && !summary && !err && <div className="empty">{runs.length || !run ? "Loading…" : "No runs yet. Run an evaluation first: uv run injectlab run"}</div>}
      {summary && view === "overview" && <Overview s={summary} />}
      {summary && view === "asr" && <AttackSuccess s={summary} />}
      {summary && view === "defences" && <Defences s={summary} />}
      {summary && view === "breakdown" && <Breakdown s={summary} />}
      {summary && view === "trials" && <TrialExplorer s={summary} key={summary.run_id} />}
      {view === "cases" && <CaseLibrary />}
    </div>
  );
}
