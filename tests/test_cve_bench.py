"""Tests for the CVE benchmark harness. No network and no model: the git tests
use a local bare repository as the "remote", and triage uses a fake."""

import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "eval", "cve"))

from build_dataset import (  # noqa: E402
    COMMIT_RE, _functions, _innermost, _is_test_path, _locate, _old_lines, in_frameworks, resolve)
from run_cve import _hits, evaluate, group, report, triage_queue  # noqa: E402

SRC = '''\
import os

class Chain:
    def run(self, q):
        code = self.llm(q)
        return eval(code)

    @staticmethod
    def helper(x):
        return x

def top():
    pass
'''


# ---------------------------------------------------------------- pure helpers

def test_functions_and_innermost():
    funcs = _functions(SRC)
    names = {n: (s, e) for n, s, e in funcs}
    assert names["Chain.run"] == (4, 6)
    assert names["Chain.helper"] == (8, 10)  # decorator line included
    assert _innermost(funcs, 6)[0] == "Chain.run"
    assert _innermost(funcs, 1) is None


def test_functions_on_broken_source():
    assert _functions("def (:") == []


def test_old_lines_changes_and_pure_insertions():
    diff = "@@ -6 +6 @@\n@@ -20,3 +20,0 @@\n@@ -30,0 +31,2 @@"
    assert _old_lines(diff) == [6, 20, 21, 22]  # an insertion changes no old line


def test_insertion_counts_for_a_function_only_when_inside_it():
    inside = _locate(SRC, "@@ -5,0 +6 @@")       # between lines 5 and 6 of run()
    between = _locate(SRC, "@@ -10,0 +11,2 @@")  # after helper(), before top()
    assert [f["name"] for f in inside[0]] == ["Chain.run"]
    assert between == ([], [], [])


def test_insertion_after_a_nested_def_counts_for_the_outer_function():
    src = "def outer():\n    def inner():\n        return 1\n    return inner()\n"
    assert [f["name"] for f in _locate(src, "@@ -3,0 +4 @@")[0]] == ["outer"]


@pytest.mark.parametrize("url,ok", [
    ("https://github.com/o/r/commit/0123abcd", True),
    ("https://github.com/o/r/pull/12/commits/0123abcd", True),
    ("https://github.com/o/r/pull/12/changes/0123abcd", True),
    ("https://github.com/o/r/pull/12", False),
    ("https://github.com/o/r/issues/3", False),
])
def test_commit_urls(url, ok):
    assert bool(COMMIT_RE.match(url)) is ok


def test_test_paths_are_excluded():
    assert _is_test_path("libs/x/tests/unit/test_a.py")
    assert _is_test_path("pkg/conftest.py")
    assert _is_test_path("docs/examples/a.py")
    assert not _is_test_path("libs/langchain/langchain/chains/base.py")


def test_framework_membership():
    assert in_frameworks("llama-index-retrievers-duckdb-retriever")
    assert in_frameworks("praisonaiagents")
    assert in_frameworks("litellm")
    assert not in_frameworks("mlflow")


def test_hits_count_functions_only_and_lines_separately():
    spec = {"functions": [{"name": "Chain.run", "start": 4, "end": 6}],
            "module_lines": [1], "changed_lines": [1, 6]}
    func, line = _hits(spec, [{"line": 6}, {"line": 5}, {"line": 1}, {"line": 12}])
    assert [f["line"] for f in func] == [6, 5]  # a module line is not a function hit
    assert [f["line"] for f in line] == [6, 1]


# ---------------------------------------------------------------- git fixture

def _sh(cwd, *args):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def _commit(work, files, message, delete=()):
    for path, text in files.items():
        full = os.path.join(work, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
    for path in delete:
        _sh(work, "git", "rm", "-q", path)
    _sh(work, "git", "add", "-A")
    _sh(work, "git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", message)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """A working repo pushed to a bare 'remote' at <base>o/r.git."""
    # Lazy blob fetches from a file:// promisor remote are blocked by default.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "protocol.file.allow")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "always")
    base = tmp_path / "remote"
    bare = base / "o" / "r.git"
    bare.parent.mkdir(parents=True)
    _sh(tmp_path, "git", "init", "-q", "--bare", str(bare))
    for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
        _sh(bare, "git", "config", key, "true")
    work = tmp_path / "work"
    work.mkdir()
    _sh(work, "git", "init", "-q", "-b", "main")
    _sh(work, "git", "remote", "add", "origin", str(bare))

    def push():
        _sh(work, "git", "push", "-q", "origin", "HEAD:main", "--force")

    return SimpleNamespace(base="file://" + str(base) + "/", work=str(work),
                           cache=str(tmp_path / "cache"), push=push)


VULN = "def run(q):\n    return eval(q)\n\ndef other():\n    return 1\n"


def test_resolve_does_not_follow_renames(remote):
    _commit(remote.work, {"pkg/chain.py": VULN}, "vulnerable")
    fix = _commit(remote.work, {"pkg/safe.py": VULN.replace("eval(q)", "int(q)")},
                  "move and fix", delete=["pkg/chain.py"])
    remote.push()
    entry, reason = resolve(remote.cache, "o/r", fix, remote.base)
    assert reason is None
    assert [f["path"] for f in entry["files"]] == ["pkg/chain.py"]  # counted as deleted
    assert [fn["name"] for fn in entry["files"][0]["functions"]] == ["run", "other"]


def test_resolve_uses_the_first_parent_of_a_merge(remote):
    base = _commit(remote.work, {"pkg/chain.py": VULN}, "vulnerable")
    _sh(remote.work, "git", "checkout", "-q", "-b", "side")
    _commit(remote.work, {"pkg/chain.py": VULN.replace("eval(q)", "int(q)")}, "fix")
    _sh(remote.work, "git", "checkout", "-q", "main")
    _sh(remote.work, "git", "-c", "user.name=t", "-c", "user.email=t@t",
        "merge", "-q", "--no-ff", "side", "-m", "merge fix")
    merge = subprocess.run(["git", "rev-parse", "HEAD"], cwd=remote.work, check=True,
                           capture_output=True, text=True).stdout.strip()
    remote.push()
    entry, _ = resolve(remote.cache, "o/r", merge, remote.base)
    assert entry["merge_commit"] is True
    assert entry["vulnerable_commit"] == base
    assert [fn["name"] for fn in entry["files"][0]["functions"]] == ["run"]


def _entry(remote, fix):
    entry, _ = resolve(remote.cache, "o/r", fix, remote.base)
    return group([{**entry, "advisory": "GHSA-x", "cve": "CVE-1", "cwes": ["CWE-94"],
                   "summary": ""}])[0]


def test_evaluate_reports_removed_and_left_after_fix(remote):
    _commit(remote.work, {"pkg/chain.py": VULN}, "vulnerable")
    removed = _commit(remote.work, {"pkg/chain.py": "def other():\n    return 2\n"}, "drop run")
    remote.push()
    r = evaluate(_entry(remote, removed), remote.cache, remote_base=remote.base)
    try:
        assert r["canary_agent"]["function_hit"] is True
        assert r["canary_agent"]["after_fix"] == "removed"
    finally:
        shutil.rmtree(r.pop("_work"), ignore_errors=True)

    _commit(remote.work, {"pkg/chain.py": VULN}, "vulnerable again")
    kept = _commit(remote.work, {"pkg/chain.py": VULN.replace("eval(q)", "eval(q.strip())")},
                   "weak fix")
    remote.push()
    r = evaluate(_entry(remote, kept), remote.cache, remote_base=remote.base)
    try:
        assert r["canary_agent"]["after_fix"] == "flag left"
        assert r["canary_agent"]["left_after_fix"][0]["rule_id"].startswith("CANARY-ASI5")
    finally:
        shutil.rmtree(r.pop("_work"), ignore_errors=True)


# ---------------------------------------------------------------- report and triage

def _side(hit, after="no flag left", left=0):
    return {"function_hit": hit, "line_hit": hit, "function_hit_any_rule": hit,
            "findings_on_vulnerable_files": 2,
            "hits": [{"rule_id": "R", "file": "a.py", "line": 1, "snippet": ""}] if hit else [],
            "line_hits": [], "after_fix": after,
            "left_after_fix": [{"rule_id": "R", "file": "a.py", "line": 9, "snippet": ""}] * left}


def _fix(cve, kind, ca, bandit, broad=False):
    return {"repo": "o/r", "fix_commit": cve, "broad": broad, "kind": kind, "cwes": [],
            "advisories": [{"advisory": "GHSA-" + cve, "cve": cve, "cwes": [], "summary": ""}],
            "changed_functions": ["f"], "canary_agent": ca, "bandit": bandit}


def test_report_tables():
    results = [
        _fix("CVE-1", "Code execution (CWE-94/95)", _side(True), _side(True)),
        _fix("CVE-2", "SQL injection (CWE-89)", _side(False), _side(True)),
        _fix("CVE-3", "SQL injection (CWE-89)", _side(False), _side(False)),
        _fix("CVE-4", "SQL injection (CWE-89)", _side(True), _side(True), broad=True),
    ]
    md = report(results)
    assert "4 advisories, 4 distinct fix commits" in md
    assert "| Hit inside a function the fix changed | 1 / 3 | 2 / 3 |" in md
    assert "| Function hit by this tool only | 0 / 3 | 1 / 3 |" in md
    assert "| Findings raised on the vulnerable files (all rules) | 6 | 6 |" in md
    assert "| SQL injection (CWE-89) | 2 | 2 | 1 |" in md
    assert "CVE-4 (broad fix)" in md


def test_triage_writes_each_verdict_to_its_own_finding(monkeypatch):
    monkeypatch.setenv("CANARY_AGENT_MOCK", "1")
    ca = _side(True, after="flag left", left=1)
    ca["_queue"] = [{"rule_id": "R", "line": 1, "side": "vulnerable"},
                    {"rule_id": "R", "line": 9, "side": "fixed"}]
    results = [{"canary_agent": ca}]

    def fake(finding, client, ctx):
        return SimpleNamespace(decision="true_positive" if finding.line == 1 else "false_positive",
                               exploitability="unknown", reason="")

    triage_queue(results, triage=fake)
    assert ca["hits"][0]["verdict"] == "TP"
    assert ca["left_after_fix"][0]["verdict"] == "FP"
