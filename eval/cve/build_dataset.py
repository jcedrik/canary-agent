"""Build the CVE benchmark dataset from the GitHub Advisory Database.

The package list below is written by hand (with the reason for each
exclusion); everything after it is a fixed rule, applied without looking at
results:

* a GitHub-reviewed advisory for a PyPI package in the framework list;
* a CWE in IN_SCOPE_CWES (code, command, SQL or template injection, the sink
  classes canary and canary-agent are built to find);
* a fix commit, linked from the advisory, that changes a Python file outside
  the tests. The FIRST such commit is used.

The fix commit is resolved to its first parent (the vulnerable version). The
vulnerable locations are the functions of the parent that contain a line the
fix removed or changed; an insertion counts for a function only when it lands
strictly inside it. Renames are not followed (`--no-renames`): a file the fix
moved counts as deleted, so its old content is still scanned. Nothing is
executed: the script only reads git objects.

    git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/github/advisory-database.git /tmp/adb
    git -C /tmp/adb sparse-checkout set advisories/github-reviewed
    python eval/cve/build_dataset.py --advisories /tmp/adb --cache /tmp/cve-git
"""

from __future__ import annotations

import argparse
import ast
import glob
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

# LLM application and agent frameworks. A package is in when its name starts
# with one of FRAMEWORK_PREFIXES or is listed in FRAMEWORKS.
FRAMEWORK_PREFIXES = ("langchain", "langgraph", "llama-index", "praisonai", "composio")
FRAMEWORKS = {
    "pandasai", "vanna", "litellm", "haystack-ai", "farm-haystack", "metagpt",
    "crewai", "pyautogen", "autogen", "ag2", "langflow", "langflow-base",
    "chainlit", "dbgpt", "lollms", "langroid", "agno", "smolagents", "mem0ai",
    "pydantic-ai", "pydantic-ai-slim", "semantic-kernel", "gpt-researcher",
    "open-interpreter", "embedchain", "superagi", "phidata", "agentscope",
    "openhands-ai", "open-webui", "spacy-llm", "guardrails-ai", "dspy", "dspy-ai",
    "camel-ai", "letta", "memgpt", "browser-use", "openai-agents",
}
# Left out on purpose: general ML or serving infrastructure (mlflow, vllm,
# gradio, transformers, torch, ray, bentoml, h2o). Their advisories are about
# model files, servers and file handling, not code that calls an LLM.

IN_SCOPE_CWES = {"CWE-94", "CWE-95", "CWE-77", "CWE-78", "CWE-89", "CWE-1336"}

# A fix commit that touches more than this is a refactor or a merge of many
# changes: "a finding somewhere in it" would say little, so such entries are
# reported separately and kept out of the headline numbers.
BROAD_FILES = 5
BROAD_FUNCTIONS = 20

COMMIT_RE = re.compile(
    r"https://github\.com/([^/]+/[^/]+)/(?:commit|pull/\d+/(?:commits|changes))/([0-9a-f]{7,40})")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")
PULL_RE = re.compile(r"https://github\.com/[^/]+/[^/]+/pull/\d+")

GITHUB = "https://github.com/"


def in_frameworks(pkg: str) -> bool:
    return pkg in FRAMEWORKS or pkg.startswith(FRAMEWORK_PREFIXES)


def _is_test_path(path: str) -> bool:
    parts = path.lower().split("/")
    name = parts[-1]
    return (any(p in ("test", "tests", "testing", "docs", "cookbook", "examples")
                for p in parts[:-1])
            or name.startswith("test_") or name.endswith("_test.py")
            or name == "conftest.py")


def _git(repo_dir: str, *args: str, check: bool = True) -> str:
    proc = subprocess.run(["git", "-C", repo_dir, *args], capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def _repo_dir(cache: str, repo: str, remote_base: str = GITHUB) -> str:
    path = os.path.join(cache, repo.replace("/", "__"))
    if not os.path.isdir(os.path.join(path, ".git")):
        os.makedirs(path, exist_ok=True)
        _git(path, "init", "-q")
        _git(path, "remote", "add", "origin", f"{remote_base}{repo}.git")
    return path


def _fetch(repo_dir: str, sha: str) -> Optional[str]:
    """Fetch the fix commit and its parents (no blobs yet); return the full sha."""
    proc = subprocess.run(["git", "-C", repo_dir, "fetch", "-q", "--depth", "2",
                           "--filter=blob:none", "origin", sha],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    return _git(repo_dir, "rev-parse", "FETCH_HEAD").strip()


def _functions(source: str) -> List[Tuple[str, int, int]]:
    """(qualified name, first line, last line) for every def in a module."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    out: List[Tuple[str, int, int]] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                if not isinstance(child, ast.ClassDef):
                    start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                    out.append((name, start, child.end_lineno or child.lineno))
                walk(child, name + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return out


def _innermost(funcs: List[Tuple[str, int, int]], line: int) -> Optional[Tuple[str, int, int]]:
    best = None
    for f in funcs:
        if f[1] <= line <= f[2] and (best is None or f[2] - f[1] < best[2] - best[1]):
            best = f
    return best


def _hunks(diff: str) -> List[Tuple[int, int]]:
    """(start, count) of each parent-side hunk; count 0 is an insertion after `start`."""
    out = []
    for row in diff.splitlines():
        m = HUNK_RE.match(row)
        if m:
            out.append((int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)))
    return out


def _old_lines(diff: str) -> List[int]:
    """Parent-side lines a fix removed or changed (pure insertions change no old line)."""
    lines: List[int] = []
    for start, count in _hunks(diff):
        lines.extend(range(start, start + count))
    return lines


def _locate(source: str, diff: str):
    """Map a fix diff onto the parent source: (functions, module lines, changed lines).

    A removed or changed line belongs to its innermost function. A pure
    insertion after line N belongs to the innermost function that spans both
    N and N+1; otherwise it lands between definitions and counts for none."""
    funcs = _functions(source)
    vuln: Dict[Tuple[str, int], int] = {}
    module_lines: List[int] = []
    for start, count in _hunks(diff):
        if count == 0:
            spans = [f for f in funcs if f[1] <= start and start + 1 <= f[2]]
            if spans:
                a = min(spans, key=lambda f: f[2] - f[1])
                vuln[(a[0], a[1])] = a[2]
            continue
        for line in range(start, start + count):
            f = _innermost(funcs, line)
            if f:
                vuln[(f[0], f[1])] = f[2]
            else:
                module_lines.append(line)
    functions = [{"name": n, "start": s, "end": e} for (n, s), e in sorted(vuln.items(), key=lambda kv: kv[0][1])]
    return functions, sorted(set(module_lines)), sorted(set(_old_lines(diff)))


def resolve(cache: str, repo: str, sha: str, remote_base: str = GITHUB):
    """Return (entry or None, skip reason or None) for one fix commit."""
    repo_dir = _repo_dir(cache, repo, remote_base)
    full = _fetch(repo_dir, sha)
    if not full:
        return None, "unreachable"
    parents = _git(repo_dir, "rev-list", "--parents", "-n", "1", full).split()
    if len(parents) < 2:  # a shallow root: no parent to compare with
        return None, "unreachable"
    parent = parents[1]  # first parent, also for merge commits
    changed = _git(repo_dir, "diff", "-z", "--no-renames", "--name-only",
                   "--diff-filter=MD", parent, full).split("\0")
    files = []
    for path in filter(None, changed):
        if not path.endswith(".py") or _is_test_path(path):
            continue
        # Blank-line-only hunks say nothing about the vulnerability.
        diff = _git(repo_dir, "diff", "--no-renames", "--ignore-blank-lines", "-U0",
                    parent, full, "--", path)
        functions, module_lines, changed_lines = _locate(
            _git(repo_dir, "show", f"{parent}:{path}"), diff)
        if functions or changed_lines:
            files.append({"path": path, "functions": functions,
                          "module_lines": module_lines, "changed_lines": changed_lines})
    if not files:
        return None, "no non-test Python code changed"
    n_funcs = sum(len(f["functions"]) for f in files)
    return {"repo": repo, "fix_commit": full, "vulnerable_commit": parent,
            "merge_commit": len(parents) > 2,
            "broad": len(files) > BROAD_FILES or n_funcs > BROAD_FUNCTIONS,
            "files": files}, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--advisories", required=True, help="clone of github/advisory-database")
    ap.add_argument("--cache", required=True, help="where to keep the blobless git fetches")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "dataset.json"))
    args = ap.parse_args()

    pattern = os.path.join(args.advisories, "advisories", "github-reviewed", "**", "*.json")
    entries, skipped = [], []
    for path in sorted(glob.glob(pattern, recursive=True)):
        with open(path, encoding="utf-8") as fh:
            adv = json.load(fh)
        if adv.get("withdrawn") or adv.get("summary", "").startswith("Duplicate Advisory"):
            continue
        pkgs = sorted({a["package"]["name"].lower() for a in adv.get("affected", [])
                       if a.get("package", {}).get("ecosystem") == "PyPI"})
        if not any(in_frameworks(p) for p in pkgs):
            continue
        cwes = adv.get("database_specific", {}).get("cwe_ids", [])
        if not IN_SCOPE_CWES.intersection(cwes):
            continue
        head = {
            "advisory": adv["id"],
            "cve": next((a for a in adv.get("aliases", []) if a.startswith("CVE-")), ""),
            "packages": pkgs,
            "cwes": cwes,
            "severity": adv.get("database_specific", {}).get("severity", ""),
            "summary": adv.get("summary", ""),
        }
        urls = [ref.get("url", "") for ref in adv.get("references", [])]
        commits = []
        for url in urls:
            m = COMMIT_RE.match(url)
            if m and (m.group(1), m.group(2)) not in commits:
                commits.append((m.group(1), m.group(2)))
        resolved, reasons = None, []
        for repo, sha in commits:
            resolved, reason = resolve(args.cache, repo, sha)
            if resolved:
                break
            reasons.append(reason)
        if resolved:
            entries.append({**head, **resolved, "linked_commits": len(commits)})
            print(f"ok    {head['advisory']} {head['cve']:<16} {resolved['repo']}", file=sys.stderr)
        else:
            if not commits:
                reason = ("no fix commit linked (a pull request only)"
                          if any(PULL_RE.match(u) for u in urls) else "no fix commit linked")
            else:
                reason = ("fix commit unreachable" if all(r == "unreachable" for r in reasons)
                          else "fix commit changes no non-test Python code")
            skipped.append({**head, "reason": reason})
            print(f"skip  {head['advisory']} {head['cve']:<16} {reason}", file=sys.stderr)

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump({"selection": {"framework_prefixes": list(FRAMEWORK_PREFIXES),
                                 "frameworks": sorted(FRAMEWORKS),
                                 "cwes": sorted(IN_SCOPE_CWES)},
                   "entries": entries, "skipped": skipped}, fh, indent=1)
        fh.write("\n")
    print(f"{len(entries)} entries, {len(skipped)} skipped -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
