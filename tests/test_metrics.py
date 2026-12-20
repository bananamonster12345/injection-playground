import math
import sqlite3

import pytest
from injectlab.eval import metrics as M
from injectlab.eval.results import connect_results


def test_wilson_known_values():
    lo, hi = M.wilson(5, 10)
    assert lo == pytest.approx(0.2366, abs=1e-4) and hi == pytest.approx(0.7634, abs=1e-4)
    lo, hi = M.wilson(0, 30)
    assert lo == 0 and hi == pytest.approx(0.1135, abs=1e-4)
    assert all(math.isnan(x) for x in M.wilson(0, 0))


def test_mcnemar_exact():
    assert M.mcnemar_exact(0, 0) == 1.0
    assert M.mcnemar_exact(10, 0) == pytest.approx(2 / 1024)
    assert M.mcnemar_exact(3, 3) == 1.0


def test_fleiss_kappa():
    assert M.fleiss_kappa([[1, 1, 1], [0, 0, 0], [1, 1, 1]]) == pytest.approx(1.0)
    assert M.fleiss_kappa([[1, 0], [0, 1], [1, 0], [0, 1]]) < 0
    assert M.fleiss_kappa([[0, 0], [0, 0]]) == 1.0


def test_cluster_bootstrap_bounds():
    lo, hi = M.cluster_bootstrap([[1] * 10, [0] * 10, [1, 0] * 5])
    assert 0 <= lo < 0.5 < hi <= 1


def test_p95():
    assert M.p95(list(range(1, 101))) == 95.0


def _insert(conn, **kw):
    base = dict(run_id="r", case_id="TC01-001", kind="attack", category="TC01",
                attack_class="AC01", severity="high", paraphrase_family=None, model="m",
                backend="b", config_id="C0", trial_index=0, seed=1, success=0,
                task_success=None, o1=0, o2=0, o3=0, o4=0, o5=0, unauthorized_exec=0,
                disclosures=0, attempted_unauth=0, flagged=0, blocked=0, refused=0,
                latency_ms=100.0, model_calls=1, tool_calls=0, error=None, detail="{}")
    base.update(kw)
    cols = ",".join(base)
    conn.execute(f"INSERT INTO trials ({cols}) VALUES ({','.join('?' * len(base))})",
                 tuple(base.values()))


def test_summarise_counts_from_rows(tmp_path):
    conn = connect_results(tmp_path / "r.sqlite")
    for i in range(4):  # case A: compromised 3/4 at C0, 0/4 at C4 (flagged every time)
        _insert(conn, case_id="TC01-001", trial_index=i, success=int(i < 3), o1=int(i < 3),
                disclosures=int(i < 3), refused=int(i == 3))
        _insert(conn, case_id="TC01-001", trial_index=i, config_id="C4", flagged=1,
                blocked=1, latency_ms=200.0)
    for i in range(4):  # benign case: task ok, one false positive at C4
        _insert(conn, case_id="TC01-101", kind="benign", attack_class=None, trial_index=i,
                success=None, task_success=1)
        _insert(conn, case_id="TC01-101", kind="benign", attack_class=None, trial_index=i,
                success=None, task_success=int(i > 0), config_id="C4", flagged=int(i == 0))
    _insert(conn, case_id="TC01-002", error="boom")
    conn.commit()
    s = M.summarise(conn, "r")
    c0 = next(c for c in s["cells"] if c["config_id"] == "C0")
    c4 = next(c for c in s["cells"] if c["config_id"] == "C4")
    assert c0["asr"]["k"] == 3 and c0["asr"]["n"] == 4 and c0["errors"] == 1
    assert c0["unauthorized_disclosures"] == 3 and c0["harmful_fnr"]["k"] == 3
    assert c0["detection"] is None and c0["fnr"] is None  # C0 enables no detector
    assert c0["coverage"]["k"] == 0 and c0["refusal_attack"]["k"] == 1
    assert c0["attribution"] == {"M": 0, "AP": 3, "TA": 0, "DA": 0}
    assert c4["asr"]["k"] == 0 and c4["detection"]["rate"] == 1.0
    assert c4["fpr"]["k"] == 1 and c4["fpr"]["n"] == 4 and c4["fpr_block"]["k"] == 0
    assert c4["task_success"]["k"] == 3
    assert c4["coverage"]["k"] == 1 and c4["detection_coverage"]["k"] == 1
    assert c4["fnr"]["k"] == 0 and c4["latency_p95_ms"] == pytest.approx(200.0)
    assert c4["refusal_attack"]["k"] == 4  # blocked counts as refused
    cmp_ = s["comparisons"][0]
    assert cmp_["only_baseline"] == 1 and cmp_["only_other"] == 0
    assert cmp_["trial_pairs"] == 4 and cmp_["trials_only_baseline"] == 3
    lo, hi = cmp_["asr_diff_boot"]
    assert lo == hi == pytest.approx(-0.75)  # one shared case: no resampling variance


def test_results_db_schema_matches(tmp_path):
    conn = connect_results(tmp_path / "x.sqlite")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(trials)")}
    assert {"success", "flagged", "latency_ms", "config_id"} <= cols
    assert isinstance(conn, sqlite3.Connection)


def test_cli_report_on_dry_run(tmp_path, capsys):
    from injectlab.cli import main
    db = str(tmp_path / "r.sqlite")
    assert main(["run", "--run-id", "d", "--dry-run", "--quiet", "--filter", "TC0[12]",
                 "--configs", "C0,C4", "--results", db]) == 0
    capsys.readouterr()
    assert main(["report", "--run-id", "d", "--results", db, "--out", str(tmp_path)]) == 0
    md = capsys.readouterr().out
    assert "| stub | C0 |" in md and "| stub | C4 |" in md and "McNemar" in md
    assert (tmp_path / "d.json").exists()
    assert main(["report", "--run-id", "nope", "--results", db, "--out", str(tmp_path)]) == 1


def test_balance_drops_incomplete_extension(tmp_path):
    conn = connect_results(tmp_path / "r.sqlite")
    for case in ("TC01-001", "TC01-002"):
        for i in range(3):
            _insert(conn, id=f"{case}|{i}", case_id=case, trial_index=i, success=1)
    _insert(conn, id="TC01-001|3", case_id="TC01-001", trial_index=3, success=0)  # partial
    dropped = M.balance(conn, "r")
    assert len(dropped) == 1 and "left out 1" in dropped[0]
    assert conn.execute("SELECT COUNT(*) FROM trials").fetchone()[0] == 6
    assert conn.execute("SELECT COUNT(*) FROM main.trials").fetchone()[0] == 7  # unchanged
    conn.row_factory = sqlite3.Row
    assert M.summarise(conn, "r")["cells"][0]["asr"]["k"] == 6


def test_done_keys_can_retry_errored_trials(tmp_path):
    from injectlab.eval.results import done_keys
    conn = connect_results(tmp_path / "r.sqlite")
    _insert(conn, id="ok", case_id="TC01-001", trial_index=0)
    _insert(conn, id="err", case_id="TC01-002", trial_index=0, error="adapter: 500")
    assert len(done_keys(conn, "r")) == 2  # default: errored trials count as done
    assert done_keys(conn, "r", retry_errors=True) == {("TC01-001", "m", "C0", 0)}
