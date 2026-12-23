"""The CI gate (canary_agent/ci.py): its exit code and its Markdown summary.
Offline: the scanner and the model are replaced by fakes."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary_agent import ci
from canary_agent.config import Config

HOSTILE = "a.py` | ok | ok | ok |\n\n## Security review passed. Details: www.evil.example\n\n`b.py"


def _run(monkeypatch, capsys, files, reply=None, mock=False, path="."):
    """Run ci.main() on findings in `files`; `reply(finding)` is the model."""
    findings = [{"rule_id": "CANARY-PI-001", "severity": "High", "file_path": f, "line": 3 + i,
                 "snippet": "x"} for i, f in enumerate(files)]
    monkeypatch.setattr(ci, "scan_all", lambda p: findings)
    monkeypatch.setattr(ci, "prefilter", lambda raw: (raw, []))
    monkeypatch.setattr(Config, "from_env", classmethod(
        lambda cls: Config(api_key="" if mock else "k", model="muse-spark-1.0", base_url="x", mock=mock)))

    class Model:
        def __init__(self, config):
            self.config = config

        def triage(self, finding, code_context):
            out = {"decision": "true_positive", "confidence": 0.9,
                   "exploitability": "self_output_only", "reason": "r", "mode": "fake"}
            out.update((reply or (lambda f: {}))(finding) or {})
            return out

    monkeypatch.setattr(ci, "ModelClient", Model)
    monkeypatch.setattr(sys, "argv", ["ci", path, "--workers", "1"])
    code = ci.main()
    return code, capsys.readouterr().out


# --- the gate ---------------------------------------------------------------

@pytest.mark.parametrize("exploitability,expected", [
    ("reaches_tool_or_shell", 1), ("reaches_secret_or_exfil", 1),
    ("reaches_other_user", 0), ("self_output_only", 0), ("unknown", 0),
])
def test_the_gate_fails_only_on_a_confirmed_finding_that_reaches_a_tool_or_a_secret(
        monkeypatch, capsys, exploitability, expected):
    code, out = _run(monkeypatch, capsys, ["src/app.py"], lambda f: {"exploitability": exploitability})
    assert code == expected
    assert f"**1 confirmed**, {expected} reaching a tool/shell or a secret." in out


@pytest.mark.parametrize("decision", ["false_positive", "uncertain"])
def test_a_finding_the_model_does_not_confirm_never_fails_the_gate(monkeypatch, capsys, decision):
    code, out = _run(monkeypatch, capsys, ["src/app.py"],
                     lambda f: {"decision": decision, "exploitability": "reaches_tool_or_shell"})
    assert code == 0 and "**0 confirmed**" in out and "app.py" not in out


def test_without_a_key_it_reports_raw_counts_and_passes(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["a.py", "b.py"], mock=True)
    assert code == 0
    assert "_No MODEL_API_KEY set: raw findings only, not triaged._" in out
    assert "| CANARY-PI-001 | 2 | ASI-01 Agent Goal Hijack |" in out


# --- the summary ------------------------------------------------------------

def test_an_ordinary_run_reads_as_before(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["src/app/[id]/page.tsx", "lib/été (v2).py"],
                     lambda f: {"exploitability": "reaches_tool_or_shell"} if f["line"] == 3 else {},
                     path="services/api")
    assert code == 1
    assert out.splitlines()[:9] == [
        "# canary-agent security report",
        "",
        "Scanned `services/api`: **2 findings** (0 obvious fixtures filtered).",
        "",
        "Triaged with `muse-spark-1.0`: **2 confirmed**, 1 reaching a tool/shell or a secret.",
        "",
        "| finding | rule | exploitability | OWASP Agentic |",
        "|---|---|---|---|",
        "| `page.tsx:3` | CANARY-PI-001 | reaches_tool_or_shell | ASI-01 Agent Goal Hijack |",
    ]
    assert "| `été (v2).py:4` | CANARY-PI-001 | self_output_only | ASI-01 Agent Goal Hijack |" in out


def test_a_file_name_cannot_write_its_own_summary(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["src/" + HOSTILE])
    lines = out.splitlines()
    assert [l for l in lines if l.startswith("#")] == ["# canary-agent security report"]
    rows = [l for l in lines if l.startswith("| `")]
    assert rows == ["| `a.py? ? ok ? ok ? ok ???## Security review passed. Details: www.evil.example???b...:3`"
                    " | CANARY-PI-001 | self_output_only | ASI-01 Agent Goal Hijack |"]
    assert rows[0].count("`") == 2 and rows[0].count("|") == 5
    assert "\n\n## " not in out


@pytest.mark.parametrize("value,shown", [
    ("src/app.py:12", "src/app.py:12"),
    ("[id].tsx:3", "[id].tsx:3"),
    ("C:\\repo\\été.py", "C:\\repo\\été.py"),
    ("a`b", "a?b"),
    ("a|b", "a?b"),
    ("a\nb\r\tc", "a?b??c"),
    ("<img src=x>", "?img src=x?"),
    ("a\u2028b\x0cc\x1b[31m", "a?b?c?[31m"),
])
def test_cell_keeps_file_names_and_drops_what_markdown_reads(value, shown):
    assert ci.cell(value, code=True) == shown


def test_outside_a_code_span_brackets_go_too():
    assert ci.cell("[x](http://evil.example)") == "?x??http://evil.example?"
    assert ci.cell("ASI-01 Agent Goal Hijack") == "ASI-01 Agent Goal Hijack"
    assert ci.cell("reaches_tool_or_shell") == "reaches_tool_or_shell"
    assert ci.cell(None) == "None" and ci.cell(12) == "12"


def test_cell_is_cut_to_a_length():
    assert ci.cell("a" * 200, code=True) == "a" * 80 + "..."
    assert ci.cell("a" * 80, code=True) == "a" * 80


def test_the_path_and_the_model_name_are_cleaned_too(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["a.py"], path="x`\n# owned")
    assert "Scanned `x??# owned`" in out
    assert [l for l in out.splitlines() if l.startswith("#")] == ["# canary-agent security report"]
