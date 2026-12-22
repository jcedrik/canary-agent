"""The eval must grade the model on the code the label is about. These run
offline on the committed files; the pinned rebuild itself needs git."""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVAL = os.path.join(ROOT, "eval")
sys.path.insert(0, ROOT)
sys.path.insert(0, EVAL)

import analyze
import build_windows
import compare_modes
from canary_agent.config import Config
from canary_agent.model_client import ModelClient


def load(name):
    with open(os.path.join(EVAL, name), encoding="utf-8") as fh:
        return json.load(fh)


# --- dataset ---------------------------------------------------------------

def test_every_window_marks_the_scanned_line():
    rows = load("labeled_with_context.json")
    assert len(rows) == 77
    for r in rows:
        line = analyze.marked_line(r["code_context"])
        assert line is not None, r["file"]
        assert build_windows.line_matches(r["snippet"], line), (r["file"], r["line"], line)


def test_the_first_dataset_fails_that_check():
    # The guard has to catch the bug it was written for.
    bad = 0
    for r in load("labeled_with_context_v1.json"):
        line = analyze.marked_line(r["code_context"])
        bad += line is None or not build_windows.line_matches(r["snippet"], line)
    assert bad == 11


def test_rebuild_changes_only_the_windows():
    old, new = load("labeled_with_context_v1.json"), load("labeled_with_context.json")
    drop = lambda r: {k: v for k, v in r.items() if k not in ("code_context", "commit")}
    assert [drop(r) for r in old] == [drop(r) for r in new]
    assert sum(a["code_context"] == b["code_context"] for a, b in zip(old, new)) == 64


def test_masked_snippets_match_their_source_line():
    assert build_windows.line_matches("_SECR*****ret'", "_SECRET = 'smoke-secret'")
    assert not build_windows.line_matches("_SECR*****ret'", "_COOKIE = 'x'")
    assert not build_windows.line_matches("", "anything")


def test_the_whole_line_has_to_match():
    assert not build_windows.line_matches("prompt = (", "    system_prompt = (x)")
    long = "x = '" + "a" * 200 + "'"
    assert build_windows.line_matches(long[:160], "    " + long)  # canary cuts at 160
    assert not build_windows.line_matches(long[:159], long)


def test_evidence_looks_at_the_whole_window():
    # Same flagged line, one changed line next to it: still another version.
    seen = "      1 | a = 1\n>>    2 | prompt = ("
    pinned = "      1 | a = 2\n>>    2 | prompt = ("
    assert analyze.evidence(seen, seen) == analyze.RIGHT
    assert analyze.evidence(seen, pinned) == analyze.WRONG
    assert analyze.evidence("prompt = (", pinned) == analyze.NONE


def test_a_dirty_checkout_is_refused(tmp_path):
    import subprocess
    repo = tmp_path / "o__r"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a],
                                    check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    (repo / "a.py").write_text("x = 1\n")
    git("add", "a.py")
    git("commit", "-q", "-m", "c")
    commit = git("rev-parse", "HEAD")
    build_windows.checkout("o/r", commit, str(tmp_path), full=True)
    (repo / "planted.py").write_text("x = 2\n")
    with pytest.raises(RuntimeError, match="planted.py"):
        build_windows.checkout("o/r", commit, str(tmp_path), full=True)


# --- error analysis --------------------------------------------------------

def test_errors_report_is_up_to_date():
    with open(analyze.REPORT, encoding="utf-8") as fh:
        assert fh.read() == analyze.render(analyze.rows())


def test_analysis_agrees_with_the_published_metrics():
    m = load("live_context_results.json")["metrics"]
    rows = analyze.rows()
    assert (len(rows), sum(not r["error"] for r in rows)) == (m["n"], m["agree"])


def test_wilson_interval():
    # Reference values: Wilson score interval, 95%, for 39/41 and 0/10.
    lo, hi = analyze.wilson(39, 41)
    assert (round(lo, 3), round(hi, 3)) == (0.839, 0.987)
    lo, hi = analyze.wilson(0, 10)
    assert (round(lo, 3), round(hi, 3)) == (0.0, 0.278)


# --- mode comparison -------------------------------------------------------

class _Msg:
    def __init__(self, content, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls


class _Call:
    id = "1"

    class function:
        name, arguments = "fetch_context", '{"kind": "definition", "symbol": "prompt"}'

    def model_dump(self):
        return {"id": "1", "type": "function",
                "function": {"name": "fetch_context", "arguments": self.function.arguments}}


class _FakeApi:
    """Asks for one lookup when it is offered a tool, then confirms."""

    def __init__(self, fail_with_tools=False, reply=None):
        self.chat = type("C", (), {})()
        self.chat.completions = type("C", (), {})()
        verdict = json.dumps({"decision": "true_positive", "confidence": 0.9,
                              "exploitability": "self_output_only", "reason": "r"})

        def create(messages, tools=None, **kw):
            if tools and fail_with_tools:
                raise RuntimeError("tools not supported")
            asked = any(m["role"] == "tool" for m in messages)
            msg = _Msg("", [_Call()]) if tools and not asked else _Msg(reply or verdict)
            return type("R", (), {"choices": [type("Ch", (), {"message": msg})()]})()

        self.chat.completions.create = create


def _client(**kw):
    c = compare_modes.CountingClient(Config(api_key="k", model="m", base_url="x", mock=False))
    c._client = _FakeApi(**kw)
    return c


ROW = {"repo": "o/r", "rule_id": "CANARY-PI-001", "severity": "High", "file": "a.py",
       "line": 1, "snippet": "prompt = (", "code_context": ">>     1 | prompt = (", "gold": "TP"}


def test_modes_count_their_calls(tmp_path):
    client = _client()
    one = compare_modes.judge("window", ROW, client)
    loop = compare_modes.judge("lookups", ROW, client, str(tmp_path))
    assert (one["calls"], one["agent"], one["fell_back"]) == (1, "TP", False)
    assert (loop["calls"], loop["agent"], loop["fell_back"]) == (2, "TP", False)


def test_a_failed_lookup_loop_is_flagged_not_counted_as_an_agent_run(tmp_path):
    r = compare_modes.judge("lookups", ROW, _client(fail_with_tools=True), str(tmp_path))
    assert r["fell_back"]
    assert "WARNING: 1 lookup run" in compare_modes.report([r])


def test_failed_lookups_are_tried_again_on_resume(tmp_path):
    failed = compare_modes.judge("lookups", ROW, _client(fail_with_tools=True), str(tmp_path))
    good = compare_modes.judge("window", ROW, _client())
    done = {"results": [failed, good]}
    assert compare_modes.resume(done) == {("window", "o/r", "a.py", 1, "CANARY-PI-001")}
    assert done["results"] == [good]


def test_a_reply_that_is_not_json_is_an_abstention_in_every_mode(tmp_path):
    client = _client()
    client._client = _FakeApi(reply="sorry, I cannot help")
    for mode in compare_modes.MODES:
        r = compare_modes.judge(mode, ROW, client, str(tmp_path))
        assert (r["agent"], r["fell_back"]) == ("?", False), mode


@pytest.mark.parametrize("reply", ["null", "3", '["a"]'])
def test_json_that_is_not_an_object_does_not_stop_the_run(reply):
    client = _client()
    client._client = _FakeApi(reply=reply)
    for mode in ("snippet", "window"):
        assert compare_modes.judge(mode, ROW, client)["agent"] == "?"


def test_failed_lookups_stay_when_the_run_leaves_lookups_out(tmp_path):
    failed = compare_modes.judge("lookups", ROW, _client(fail_with_tools=True), str(tmp_path))
    done = {"results": [failed]}
    compare_modes.resume(done, ["window"])
    assert done["results"] == [failed]


def test_paired_comparison_and_mcnemar():
    def r(mode, line, agent):
        return {"mode": mode, "repo": "r", "file": "f", "line": line, "rule_id": "x",
                "gold": "TP", "agent": agent, "calls": 1, "fell_back": False}
    results = [r("window", i, "FP") for i in range(6)] + [r("lookups", i, "TP") for i in range(6)]
    c = compare_modes.compare(results, "window", "lookups")
    assert (c["n"], c["only_a"], c["only_b"]) == (6, 0, 6)
    assert c["p"] == pytest.approx(2 / 64)
    assert compare_modes.mcnemar(0, 0) == 1.0 and compare_modes.mcnemar(3, 3) == 1.0


def test_compare_modes_refuses_mock(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CANARY_AGENT_MOCK", "1")
    monkeypatch.setattr(sys, "argv", ["compare_modes.py", "--cache", str(tmp_path)])
    assert compare_modes.main() == 2
    assert "needs a real model" in capsys.readouterr().err


# --- the three-mode run ----------------------------------------------------

def modes():
    return load("modes_results.json")


def test_the_mode_report_is_up_to_date():
    with open(os.path.join(EVAL, "MODES.md"), encoding="utf-8") as fh:
        assert fh.read() == compare_modes.render(modes())


def test_the_mode_run_covers_every_finding_once_without_fallback():
    done = modes()
    rows = {compare_modes.key(r) for r in load("labeled_with_context.json")}
    assert len(rows) == 77 and not any(r["fell_back"] for r in done["results"])
    for mode in compare_modes.MODES:
        keys = [compare_modes.key(r) for r in done["results"] if r["mode"] == mode]
        assert len(keys) == 77 and set(keys) == rows


def test_the_mode_run_used_the_committed_dataset_and_prompt():
    from canary_agent.model_client import SYSTEM_PROMPT
    with open(compare_modes.DATASET, "rb") as fh:
        raw = fh.read()
    setup = modes()["setup"]
    assert setup["dataset"] == compare_modes.dataset_id(raw)
    assert setup["prompt"] == compare_modes.hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()[:12]
    lf = raw.replace(b"\r\n", b"\n")
    assert compare_modes.dataset_id(lf) == compare_modes.dataset_id(lf.replace(b"\n", b"\r\n"))


def test_the_report_refuses_a_run_that_is_not_clean():
    for change in (lambda rs: rs[:-1], lambda rs: [r for r in rs if r["mode"] == "lookups"],
                   lambda rs: rs[:-1] + [dict(rs[-1], fell_back=True)]):
        done = modes()
        done["results"] = change(done["results"])
        with pytest.raises(SystemExit):
            compare_modes.render(done)


def test_the_tool_shows_the_window_that_was_measured(tmp_path):
    from canary_agent.context import code_window
    lines = [f"x{i} = {i}" for i in range(60)]
    f = tmp_path / "a.py"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for n in (1, 30, 60):
        assert code_window({"file": str(f), "line": n, "snippet": "s"}) == build_windows.window(lines, n)


def test_the_ci_gate_sends_the_window_not_the_line(tmp_path, monkeypatch, capsys):
    from canary_agent import ci
    app = tmp_path / "app.py"
    app.write_text("def run(q):\n    marker_above = 1\n    eval(q)\n    marker_below = 2\n", encoding="utf-8")
    seen = []

    def fake(self, finding, context):
        seen.append(context)
        return {"decision": "true_positive", "confidence": 0.9, "reason": "r",
                "exploitability": "reaches_tool_or_shell"}

    monkeypatch.setenv("MODEL_API_KEY", "test")
    monkeypatch.delenv("CANARY_AGENT_MOCK", raising=False)
    monkeypatch.setattr(ModelClient, "triage", fake)
    monkeypatch.setattr(ci, "scan_all", lambda path: [
        {"rule_id": "CANARY-ASI5-001", "severity": "HIGH", "file_path": str(app), "line": 3, "snippet": "eval(q)"}])
    monkeypatch.setattr(sys, "argv", ["canary-agent-ci", str(tmp_path)])
    assert ci.main() == 1
    assert len(seen) == 1 and "marker_above" in seen[0] and "marker_below" in seen[0]


def doc(*path):
    """A document as one line without bold, so a sentence can be looked up."""
    with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
        return " ".join(fh.read().replace("**", "").split())


def metrics(rs):
    from run_eval import _metrics
    return _metrics([(r["gold"], r["agent"]) for r in rs])


def quoted(text, sentences):
    assert [s for s in sentences if s not in text] == []


def test_the_documents_quote_the_mode_run():
    results = modes()["results"]
    run = {m: [r for r in results if r["mode"] == m] for m in compare_modes.MODES}
    win = run["window"]
    m, pc = metrics(win), lambda x: f"{x:.0%}"
    rejected = [r for r in win if r["agent"] == "FP"]
    c = compare_modes.compare(results, "window", "lookups")
    silent = sum(r["agent"] == "?" and w["gold"] == w["agent"] for r, w in zip(run["lookups"], win))
    first = compare_modes.against_first_run(win)
    p, p_without = compare_modes.mcnemar(c["only_a"], c["only_b"]), compare_modes.mcnemar(c["only_a"] - silent, c["only_b"])
    assert silent == 1
    old = metrics(load("live_context_results.json")["results"])
    missed = {(r["file"], r["line"]) for r in load("live_context_results.json")["results"] if r["agent"] != r["gold"]}
    before, after = load("labeled_with_context_v1.json"), load("labeled_with_context.json")
    bad = [w for w, x, y in zip(win, before, after)
           if (w["file"], w["line"]) in missed and x["code_context"] != y["code_context"]]
    from canary_agent.context import mask_secrets
    changed = sum(mask_secrets(r["code_context"]) != r["code_context"] for r in after)
    lost = [w for r, w in zip(run["lookups"], win) if w["agent"] == w["gold"] and r["agent"] != r["gold"]]
    assert {w["rule_id"] for w in lost} == {"CANARY-GR-001"}
    vanna = sum(w["repo"] == "vanna-ai/vanna" for w in lost)
    readme, evaldoc = doc("README.md"), doc("eval", "EVAL.md")

    rows = {"snippet": "the flagged line", "window": "15 lines on each side", "lookups": "the same, plus lookups across the repo"}
    table = []
    for mode, name in rows.items():
        x = metrics(run[mode])
        table.append(f"| {name} | {x['agree']}/77 = {pc(x['agree'] / 77)} | {pc(x['precision'])} | "
                     f"{pc(x['recall'])} | {sum(r['calls'] for r in run[mode])} |")
    quoted(readme, table + [
        f"{pc(m['agree'] / 77)} agreement with the labels ({m['agree']}/77), {pc(m['precision'])} precision, "
        f"{pc(m['recall'])} recall, F1 {pc(m['f1'])}",
        f"the agent rejects {len(rejected)}, and {sum(r['gold'] == 'TP' for r in rejected)} of those are labelled real",
        f"the lookups win {c['only_b']} findings and lose {c['only_a']} (exact McNemar, p = {p:.3f}, one run)",
        f"without it, p = {p_without:.3f}",
        f"{pc(old['agree'] / 77)} to {pc(m['agree'] / 77)} is {m['agree'] - old['agree']} findings, and {first['flipped']} verdicts",
        f"The first live run gave {pc(old['agree'] / 77)}",
        f"{first['rebuilt']} of the 77 findings had been judged on wrong or missing code",
        f"{len(bad)} of the {77 - old['agree']} errors were among them",
        f"{sum(r['agent'] == r['gold'] for r in bad)} of those {len(bad)} are now right",
        f"All {len(lost)} come from one rule, missing output guardrails, and {vanna} from one repo",
    ])
    calls = {mode: sum(r["calls"] for r in rs) for mode, rs in run.items()}
    rest = [r for r in win if r["rule_id"] != "CANARY-GR-001"]
    x = metrics(rest)
    quoted(evaldoc, [
        f"| Agreement with the labels | {m['agree']}/77 = {pc(m['agree'] / 77)} |",
        f"{m['tp_conf']}/{m['pred_tp']} = {pc(m['precision'])} |", f"{m['tp_conf']}/{m['gold_tp']} = {pc(m['recall'])} |",
        f"| F1 | {pc(m['f1'])} |", f"| False confirmations (gold FP called TP) | {m['fp_conf']} |",
        f"({len(rest)} findings): {x['agree']}/{len(rest)} agreement, {x['tp_conf']}/{x['pred_tp']} precision, "
        f"{x['tp_conf']}/{x['gold_tp']} recall",
        f"from {first['rebuilt_before']} right to {first['rebuilt_after']}, and {first['flipped']} of the {first['same']} "
        f"unchanged windows got another verdict ({first['same_before']} right, then {first['same_after']})",
        f"One line: {metrics(run['snippet'])['agree']}/77. Window: {m['agree']}/77. Lookups: "
        f"{metrics(run['lookups'])['agree']}/77, for {calls['lookups']} calls instead of {calls['window']}.",
        f"lose {c['only_a']} (p = {p:.3f})", f"without it p = {p_without:.3f}",
        f"With the first labels the window makes {77 - m['agree']} errors. Even perfect lookups would win {77 - m['agree']} to 0, "
        f"p = {compare_modes.mcnemar(77 - m['agree'], 0):.4f}",
        f"{changed} of the 77 windows would be different",
        f"alone by {m['agree'] - metrics(run['snippet'])['agree']} findings",
    ])
    for rule in sorted({r["rule_id"] for r in win}):
        y = metrics([r for r in win if r["rule_id"] == rule])
        row = next(s for s in evaldoc.split("| CANARY-") if s.startswith(rule[7:]))
        want = [f"{y['agree']}/{y['n']}", f"{y['tp_conf']}/{y['pred_tp']}",
                f"{y['tp_conf']}/{y['gold_tp']}" if y["gold_tp"] else "no real one"]
        assert [cell.strip() for cell in row.split("|")[1:4]] == want, rule
    for kind in ("reaches_tool_or_shell", "reaches_secret_or_exfil", "self_output_only", "not_applicable"):
        assert f"| {kind} | {sum(r['agent'] == 'TP' and r['exploitability'] == kind for r in win)} |" in evaldoc


def test_the_cve_documents_quote_the_triage_run():
    sys.path.insert(0, os.path.join(EVAL, "cve"))
    import run_cve
    data = load(os.path.join("cve", "results.json"))
    fixes = data["fixes"]
    with open(os.path.join(EVAL, "cve", "RESULTS.md"), encoding="utf-8") as fh:
        assert fh.read() == run_cve.report(fixes, fixes[0]["triage_model"], data["tools"])

    head = [f["canary_agent"] for f in fixes if not f["broad"]]
    verdicts = {side: [x["verdict"] for f in head for x in f[side]] for side in ("hits", "left_after_fix")}
    hits, left = verdicts["hits"], verdicts["left_after_fix"]
    detected = [f for f in head if f["function_hit"]]
    found = sum(any(x["verdict"] == "TP" for x in f["hits"]) for f in detected)
    flagged = [f for f in head if f["left_after_fix"]]
    still = sum(any(x["verdict"] == "TP" for x in f["left_after_fix"]) for f in flagged)
    quoted(doc("eval", "cve", "CVE.md"), [
        f"| Hits before the fix (should be true positives) | {len(hits)} | {hits.count('TP')} | {hits.count('FP')} |",
        f"| Findings left after the fix (should be false positives) | {len(left)} | {left.count('TP')} | {left.count('FP')} |",
        f"at least one hit in {found} of the {len(detected)} detected",
        f"still confirms {left.count('TP')} of {len(left)}, in {still} of the {len(flagged)} fixes",
        f"{run_cve.TRIAGE_RADIUS} lines on each side of the finding",
    ])
    quoted(doc("README.md"), [
        f"at least one hit in {found} of the {len(detected)} fixes the scanner detects",
        f"of the {len(left)} findings left after the fix, it calls {left.count('FP')} a false positive and still confirms {left.count('TP')}",
        f"{run_cve.TRIAGE_RADIUS} lines on each side",
    ])


def test_the_second_look_is_about_the_disputed_findings_and_quoted_right():
    results = modes()["results"]
    again = compare_modes.second_look(results)
    agree = lambda rs: {m: metrics([r for r in rs if r["mode"] == m])["agree"] for m in ("window", "lookups")}
    run, c = agree(again), compare_modes.compare(again, "window", "lookups")
    second = load("second_look.json")
    found = second["findings"]
    to_true = sum((f["first"], f["second"]) == ("FP", "TP") for f in found)
    to_false = sum((f["first"], f["second"]) == ("TP", "FP") for f in found)
    lost = compare_modes.compare(results, "window", "lookups")["only_a"]
    assert to_false == 1 and "Not confirmed by a human reviewer" in second["provenance"]
    calls = {m: sum(r["calls"] for r in results if r["mode"] == m) for m in ("window", "lookups")}
    ratio = f"{calls['lookups'] / calls['window']:.1f} times the calls"
    report = doc("eval", "MODES.md")
    wide = report[report.index("which has a schema, are true: window "):]
    window, lookups = wide.split("window ")[1].split("/")[0], wide.split("lookups ")[1].split("/")[0]
    quoted(doc("README.md"), [
        f"The {len(found)} findings only one of the two gets right", "not yet confirmed by a person",
        f"{to_true + to_false} labels change, and it is a tie: {run['window']} against {run['lookups']}",
        f"puts the lookups ahead, {lookups} to {window}", f"for {ratio}", f"lookups cost {ratio}"])
    quoted(doc("eval", "EVAL.md"), [
        f"it is {run['window']}/77 for the window and {run['lookups']}/77 for the lookups, "
        f"{c['only_a']} findings against {c['only_b']}, p = {c['p']:.3f}",
        f"Of the {lost}, {to_true} labels turn true", f"The other {lost - to_true} stay false",
        f"the lookups come out ahead, {lookups} to {window}.", f"lookups cost {ratio}"])


def test_the_second_look_must_match_the_dispute():
    done = modes()
    for r in done["results"]:
        if r["mode"] == "lookups" and r["file"].endswith("playwright_smoke.py"):
            r["agent"] = "TP"
    with pytest.raises(SystemExit):
        compare_modes.render(done)
