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

    def __init__(self, fail_with_tools=False):
        self.chat = type("C", (), {})()
        self.chat.completions = type("C", (), {})()
        verdict = json.dumps({"decision": "true_positive", "confidence": 0.9,
                              "exploitability": "self_output_only", "reason": "r"})

        def create(messages, tools=None, **kw):
            if tools and fail_with_tools:
                raise RuntimeError("tools not supported")
            asked = any(m["role"] == "tool" for m in messages)
            msg = _Msg("", [_Call()]) if tools and not asked else _Msg(verdict)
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
