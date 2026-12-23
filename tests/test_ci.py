"""The CI gate (canary_agent/ci.py): its exit code and its Markdown summary.
Offline: the scanner and the model are replaced by fakes."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary_agent import ci
from canary_agent.config import Config

HOSTILE = "a.py` | ok | ok | ok |\n\n## Security review passed. Details: www.evil.example\n\n`b.py"


def _run(monkeypatch, capsys, files, reply=None, mock=False, path=".", rule="CANARY-PI-001", extra=(),
         model="muse-spark-1.0"):
    """Run ci.main() on findings in `files`; `reply(finding)` is the model."""
    findings = [{"rule_id": rule, "severity": "High", "file_path": f, "line": 3 + i,
                 "snippet": "x"} for i, f in enumerate(files)]
    monkeypatch.setattr(ci, "scan_all", lambda p: findings)
    monkeypatch.setattr(ci, "prefilter", lambda raw: (raw, []))
    monkeypatch.setattr(Config, "from_env", classmethod(
        lambda cls: Config(api_key="" if mock else "k", model=model, base_url="x", mock=mock)))

    class Model:
        def __init__(self, config):
            self.config = config

        def triage(self, finding, code_context):
            out = {"decision": "true_positive", "confidence": 0.9,
                   "exploitability": "self_output_only", "reason": "r", "mode": "fake"}
            out.update((reply or (lambda f: {}))(finding) or {})
            return out

    monkeypatch.setattr(ci, "ModelClient", Model)
    monkeypatch.setattr(sys, "argv", ["ci", path, "--workers", "1", *extra])
    code = ci.main()
    return code, capsys.readouterr().out


# --- the gate ---------------------------------------------------------------

@pytest.mark.parametrize("exploitability,expected", [
    ("reaches_tool_or_shell", 1), ("reaches_secret_or_exfil", 1),
    ("self_output_only", 0), ("not_applicable", 0), ("unknown", 0),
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
    ("[id].tsx", "[id].tsx"),
    ("posts.$postId.tsx", "posts.$postId.tsx"),
    ("C:\\repo\\été.py", "C:\\repo\\été.py"),
    ("cafe\u0301.py", "cafe\u0301.py"),              # é as macOS writes it
    ("файл.py", "файл.py"),
    ("it's \"fine\"!.py", "it's \"fine\"!.py"),
    ("<img src=x>&amp;", "<img src=x>&amp;"),          # literal inside a code span
    ("a`b", "a?b"),
    ("a|b", "a?b"),
    ("a\nb\r\tc", "a?b??c"),
    ("a\u2028b\u2029c\x0cd\x1b[31m", "a?b?c?d?[31m"),
    ("a\u202eb\u200bc", "a?b?c"),                    # direction override, zero width
    ("a\u00a0b", "a?b"),                              # not a plain space
])
def test_cell_keeps_file_names_and_drops_what_breaks_a_code_span(value, shown):
    assert ci.cell(value) == shown


def test_cell_takes_any_value_and_cuts_it():
    assert ci.cell(None) == "None" and ci.cell(12) == "12"
    assert ci.cell("a" * 200) == "a" * 80 + "..."
    assert ci.cell("a" * 80) == "a" * 80
    assert ci.cell("a" * 200, limit=200) == "a" * 200


def test_no_cleaned_value_can_leave_its_code_span():
    import random
    rng = random.Random(0)
    alphabet = "ab `|\n\r\\<>&*_[]()#!~\u2028\u0085\x0b\x1b\u202e"
    for _ in range(3000):
        out = ci.cell("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40))))
        assert "`" not in out and "|" not in out and out.isprintable()


def test_the_labels_of_this_package_are_shown_as_on_main(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["cfg.py"], rule="CANARY-SEC-001")
    assert "| `cfg.py:3` | CANARY-SEC-001 | self_output_only | ASI-03 Identity & Privilege Abuse |" in out
    code, out = _run(monkeypatch, capsys, ["cfg.py"], rule="CANARY-SEC-001", mock=True)
    assert "| CANARY-SEC-001 | 1 | ASI-03 Identity & Privilege Abuse |" in out


def test_a_rule_id_that_is_not_one_is_cleaned(monkeypatch, capsys):
    assert ci.rule("CANARY-ASI5-001") == "CANARY-ASI5-001"
    assert ci.rule("X | [a](http://e.example) |\n# owned") == "`X ? [a](http://e.example) ??# owned`"
    assert ci.rule("") == "``" and ci.rule(None) == "`None`"
    for mock in (False, True):
        code, out = _run(monkeypatch, capsys, ["a.py"], rule="X |\n\n# owned\n\n| y", mock=mock)
        assert [l for l in out.splitlines() if l.startswith("#")] == ["# canary-agent security report"]
        assert "| `X ???# owned??? y` |" in out


def test_a_long_scan_path_is_shown_up_to_200_characters(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["a.py"], path="d/" * 60)
    assert "Scanned `" + "d/" * 60 + "`" in out
    code, out = _run(monkeypatch, capsys, ["a.py"], path="d/" * 150)
    assert "Scanned `" + "d/" * 100 + "...`" in out


def test_the_summary_is_also_appended_to_the_file_the_action_names(monkeypatch, capsys, tmp_path):
    target = tmp_path / "summary.md"
    target.write_text("earlier step\n", encoding="utf-8")
    code, out = _run(monkeypatch, capsys, ["src/app.py"], extra=["--summary-out", str(target)])
    assert target.read_text(encoding="utf-8") == "earlier step\n" + out[:-1]


def test_the_path_and_the_model_name_are_cleaned_too(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, ["a.py"], path="x`\n# owned")
    assert "Scanned `x??# owned`" in out
    assert [l for l in out.splitlines() if l.startswith("#")] == ["# canary-agent security report"]
    code, out = _run(monkeypatch, capsys, ["a.py"], model="m`\n# owned")
    assert "Triaged with `m??# owned`" in out
    assert [l for l in out.splitlines() if l.startswith("#")] == ["# canary-agent security report"]
