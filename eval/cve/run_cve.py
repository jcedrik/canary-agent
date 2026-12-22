"""Run the scanner, and optionally the triage agent, on known CVEs.

dataset.json (built by build_dataset.py) lists advisories with their fix
commit. Advisories that share a fix commit are one vulnerable location, so this
script works per distinct fix. For each one it:

1. writes the files the fix changed, as they were before the fix (vulnerable)
   and after it (fixed), into a scratch directory, and scans each side with
   the same scan canary-agent uses (canary plus the in-repo detectors);
2. on the vulnerable side, counts a FUNCTION hit when a finding of an
   injection rule (RELEVANT_RULES) falls inside a function the fix changed,
   and a LINE hit when it falls on a line the fix removed or changed; hits by
   any rule are kept as a secondary, looser number;
3. on the fixed side, looks the same functions up by name: a function the fix
   deleted is "removed", otherwise the injection findings still inside it are
   "left after fix";
4. with --baseline, does the same with bandit on the same files;
5. with --triage, asks the triage model about every vulnerable-side hit (it
   should say true positive) and every finding left after the fix (it should
   say false positive).

Only the changed files are scanned, so cross-file flows are out of reach by
construction. Nothing from the target projects is executed.

    python eval/cve/run_cve.py --cache /tmp/cve-git --baseline
    MODEL_API_KEY=... python eval/cve/run_cve.py --cache /tmp/cve-git --baseline --triage
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import warnings
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)

from build_dataset import (  # noqa: E402
    BROAD_FILES, BROAD_FUNCTIONS, GITHUB, _fetch, _functions, _repo_dir)
from canary_agent.rescan import scan_all  # noqa: E402

# Rules that look for the vulnerability classes in the dataset (code, command,
# SQL or template injection). A finding of any other rule inside a changed
# function (a bare except, an assert, a weak hash) is not a detection.
RELEVANT_RULES = {
    # canary-agent: eval/exec/compile (ASI5), shell or eval sinks inside agent
    # tools (EA-001), the exec/shell/SQL taint rules, and the source-less SQL,
    # template and shell rules (injection_rules.py).
    "canary-agent": ("CANARY-ASI5-", "CANARY-EA-001", "CANARY-TAINT-EXEC",
                     "CANARY-TAINT-SHELL", "CANARY-TAINT-SQL", "CANARY-SQL-001",
                     "CANARY-SSTI-", "CANARY-SHELL-001"),
    # bandit: exec (B102), eval (B307), shell and process calls (B601-B607),
    # SQL built from strings (B608-B611), template environments (B701, B702).
    "bandit": ("B102", "B307", "B601", "B602", "B603", "B604", "B605", "B606",
               "B607", "B608", "B609", "B610", "B611", "B701", "B702"),
}

# Lines on each side of a finding shown to the triage model. The committed run
# used 8; the tool itself now shows 15.
TRIAGE_RADIUS = 8

# One kind per fix, for the table of misses: the first CWE class that matches.
KINDS = (("SQL injection (CWE-89)", {"CWE-89"}),
         ("Template injection (CWE-1336)", {"CWE-1336"}),
         ("Command injection (CWE-77/78)", {"CWE-77", "CWE-78"}),
         ("Code execution (CWE-94/95)", {"CWE-94", "CWE-95"}))


def relevant(tool: str, rule_id: str) -> bool:
    return rule_id.startswith(RELEVANT_RULES[tool])


def kind(cwes: List[str]) -> str:
    for name, ids in KINDS:
        if ids.intersection(cwes):
            return name
    return "other"


def bandit_scan(root: str) -> List[dict]:
    """Baseline: bandit (generic Python SAST) on the same files, same shape."""
    proc = subprocess.run(["bandit", "-q", "-r", "-f", "json", root],
                          capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"bandit: unreadable output for {root}: {proc.stderr[:300]}") from exc
    for err in data.get("errors", []):
        print(f"bandit error: {err.get('filename')}: {err.get('reason')}", file=sys.stderr)
    return [{"rule_id": r.get("test_id", ""), "file_path": r.get("filename", ""),
             "line": r.get("line_number", 0), "snippet": (r.get("code") or "").strip()}
            for r in data.get("results", [])]


def _show(repo_dir: str, commit: str, path: str) -> Optional[str]:
    proc = subprocess.run(["git", "-C", repo_dir, "show", f"{commit}:{path}"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.stdout if proc.returncode == 0 else None


def _materialize(root: str, repo_dir: str, commit: str, paths: List[str]) -> Dict[str, str]:
    """Write each path at `commit` under root; return {path: source} for those that exist."""
    sources = {}
    for path in paths:
        src = _show(repo_dir, commit, path)
        if src is None:
            continue
        dest = os.path.join(root, path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(src)
        sources[path] = src
    return sources


def _by_file(root: str, findings: List[dict]) -> Dict[str, List[dict]]:
    out: Dict[str, List[dict]] = {}
    for f in findings:
        fp = f.get("file_path") or f.get("file") or ""
        rel = os.path.relpath(os.path.abspath(fp), root).replace(os.sep, "/")
        out.setdefault(rel, []).append(dict(f, rel_path=rel))
    return out


def _brief(f: dict) -> dict:
    return {"rule_id": f.get("rule_id", ""), "file": f["rel_path"],
            "line": int(f.get("line", 0) or 0), "snippet": (f.get("snippet") or "")[:200]}


def _hits(spec: dict, found: List[dict]):
    """(findings inside a changed function, findings on a changed line) of one file."""
    changed = set(spec.get("changed_lines", []))
    func, line = [], []
    for f in found:
        ln = int(f.get("line", 0) or 0)
        if any(fn["start"] <= ln <= fn["end"] for fn in spec["functions"]):
            func.append(f)
        if ln in changed:
            line.append(f)
    return func, line


def _side(tool: str, entry: dict, vfind: Dict[str, List[dict]],
          ffind: Optional[Dict[str, List[dict]]], fixed_src: Dict[str, str]) -> dict:
    """Score one tool on one fix."""
    func, line, left = [], [], []
    seen_left = set()
    hit_funcs, hit_funcs_removed = 0, 0
    for spec in entry["files"]:
        path = spec["path"]
        fh, lh = _hits(spec, vfind.get(path, []))
        func += fh
        line += lh
        if ffind is None:
            continue
        fixed_funcs = {n: (s, e) for n, s, e in _functions(fixed_src.get(path, ""))}
        for fn in spec["functions"]:
            held_hit = any(fn["start"] <= int(f.get("line", 0) or 0) <= fn["end"]
                           and relevant(tool, f.get("rule_id", "")) for f in fh)
            if fn["name"] not in fixed_funcs:
                hit_funcs += held_hit
                hit_funcs_removed += held_hit
                continue
            hit_funcs += held_hit
            s, e = fixed_funcs[fn["name"]]
            for f in ffind.get(path, []):
                ln = int(f.get("line", 0) or 0)
                key = (path, ln, f.get("rule_id", ""))
                # nested or same-name functions must not count one finding twice
                if relevant(tool, key[2]) and s <= ln <= e and key not in seen_left:
                    seen_left.add(key)
                    left.append(f)
    rel_func = [f for f in func if relevant(tool, f.get("rule_id", ""))]
    rel_line = [f for f in line if relevant(tool, f.get("rule_id", ""))]
    out = {
        "function_hit": bool(rel_func), "line_hit": bool(rel_line),
        "function_hit_any_rule": bool(func),
        "findings_on_vulnerable_files": sum(len(v) for v in vfind.values()),
        "hits": [_brief(f) for f in rel_func], "line_hits": [_brief(f) for f in rel_line],
    }
    if ffind is not None:
        # A function the fix deleted cannot hold a finding: when every function
        # that held a hit is gone, say "removed" instead of counting it as clean.
        out["after_fix"] = ("flag left" if left else
                            "removed" if hit_funcs and hit_funcs == hit_funcs_removed
                            else "no flag left")
        out["left_after_fix"] = [_brief(f) for f in left]
        out["_queue"] = [dict(f, side="vulnerable") for f in rel_func] + \
                        [dict(f, side="fixed") for f in left]
    return out


def evaluate(fix: dict, cache: str, baseline: bool = False, remote_base: str = GITHUB) -> dict:
    repo_dir = _repo_dir(cache, fix["repo"], remote_base)
    if subprocess.run(["git", "-C", repo_dir, "cat-file", "-e", fix["fix_commit"]],
                      capture_output=True).returncode != 0 \
            and not _fetch(repo_dir, fix["fix_commit"]):
        raise RuntimeError(f"cannot fetch {fix['repo']}@{fix['fix_commit']}")
    paths = [f["path"] for f in fix["files"]]
    work = tempfile.mkdtemp(prefix="cve-")
    try:
        vroot, froot = os.path.join(work, "vulnerable"), os.path.join(work, "fixed")
        vuln_src = _materialize(vroot, repo_dir, fix["vulnerable_commit"], paths)
        if len(vuln_src) != len(paths):
            # every listed file existed in the parent; a missing one is a fetch failure,
            # and scanning the rest would turn it into a silent miss
            raise RuntimeError(f"could not read {sorted(set(paths) - set(vuln_src))} "
                               f"at {fix['repo']}@{fix['vulnerable_commit']}")
        fixed_src = _materialize(froot, repo_dir, fix["fix_commit"], paths)
        vfind = _by_file(vroot, scan_all(vroot)) if os.path.isdir(vroot) else {}
        ffind = _by_file(froot, scan_all(froot)) if os.path.isdir(froot) else {}
        out = {k: fix[k] for k in ("repo", "fix_commit", "broad", "advisories", "cwes", "kind")}
        out["canary_agent"] = _side("canary-agent", fix, vfind, ffind, fixed_src)
        out["changed_functions"] = [fn["name"] for spec in fix["files"] for fn in spec["functions"]]
        if baseline:
            bfind = _by_file(vroot, bandit_scan(vroot)) if os.path.isdir(vroot) else {}
            out["bandit"] = _side("bandit", fix, bfind, None, fixed_src)
        out["_work"] = work
        return out
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


def group(entries: List[dict]) -> List[dict]:
    """One record per distinct fix commit, carrying all its advisories."""
    fixes: Dict[tuple, dict] = {}
    for e in entries:
        key = (e["repo"], e["fix_commit"])
        if key not in fixes:
            fixes[key] = {k: e[k] for k in ("repo", "fix_commit", "vulnerable_commit", "broad", "files")}
            fixes[key]["advisories"] = []
            fixes[key]["cwes"] = []
        fixes[key]["advisories"].append({k: e[k] for k in ("advisory", "cve", "cwes", "summary")})
        fixes[key]["cwes"] = sorted(set(fixes[key]["cwes"]) | set(e["cwes"]))
    for fx in fixes.values():
        fx["kind"] = kind(fx["cwes"])
    return list(fixes.values())


def triage_queue(results: List[dict], triage=None) -> str:
    """Triage every queued finding once; return the model id (or MOCK)."""
    from canary_agent.config import Config
    from canary_agent.context import code_window
    from canary_agent.model_client import ModelClient
    from canary_agent.schema import Finding

    if triage is None:
        from canary_agent.triage import triage_finding as triage
    config = Config.from_env()
    client = ModelClient(config)
    mode = "MOCK (not real)" if config.mock else config.model
    print(f"triage model: {mode}", file=sys.stderr)

    jobs = []
    for r in results:
        side = r["canary_agent"]
        for i, f in enumerate(side["_queue"]):
            jobs.append((side, i, f))

    def one(job):
        side, i, f = job
        finding = Finding(rule_id=f.get("rule_id", ""), severity=f.get("severity", ""),
                          file=f.get("file_path", ""), line=int(f.get("line", 0) or 0),
                          snippet=f.get("snippet", ""))
        return side, i, f, triage(finding, client,
                                  code_window({"file": finding.file, "line": finding.line},
                                              radius=TRIAGE_RADIUS))

    with ThreadPoolExecutor(max_workers=8) as pool:
        for side, i, f, v in pool.map(one, jobs):
            n_hits = len(side["hits"])
            target = side["hits"][i] if i < n_hits else side["left_after_fix"][i - n_hits]
            target["verdict"] = {"true_positive": "TP", "false_positive": "FP"}.get(
                v.decision, "uncertain")
            target["exploitability"] = v.exploitability
            target["reason"] = (v.reason or "")[:300]
    return mode


def _yn(b: bool) -> str:
    return "yes" if b else "no"


def tool_versions(baseline: bool) -> Dict[str, str]:
    from importlib.metadata import PackageNotFoundError, version
    out = {}
    for name in ["canary-sast"] + (["bandit"] if baseline else []):
        try:
            out[name] = version(name)
        except PackageNotFoundError:
            out[name] = "not installed"
    return out


def report(results: List[dict], triage_model: str = "", versions: Optional[Dict[str, str]] = None) -> str:
    head = [r for r in results if not r["broad"]]
    broad = [r for r in results if r["broad"]]
    n = len(head)
    ca = [r["canary_agent"] for r in head]
    fh = sum(s["function_hit"] for s in ca)
    after = Counter(s.get("after_fix") for s in ca if s["function_hit"])
    n_adv = sum(len(r["advisories"]) for r in results)
    rows = [
        "# canary-agent on known CVEs",
        "",
        "Generated by `eval/cve/run_cve.py` from `eval/cve/dataset.json`. Selection",
        "rule and method: `eval/cve/build_dataset.py` and `eval/cve/CVE.md`.",
        "",
        f"{n_adv} advisories, {len(results)} distinct fix commits. Headline set:",
        f"**{n} fixes** (at most {BROAD_FILES} files and {BROAD_FUNCTIONS} functions changed;",
        f"{len(broad)} broad fixes are listed below but kept out of these numbers).",
        "",
        "Tools: " + (", ".join(f"{k} {v}" for k, v in (versions or {}).items()) or "not recorded") + ".",
        "",
        "A hit is a finding of an injection rule (`RELEVANT_RULES` in `run_cve.py`).",
        "",
        "| Measure | canary-agent | bandit |",
        "|---|---|---|",
    ]
    has_b = all("bandit" in r for r in head)
    bd = [r["bandit"] for r in head] if has_b else []

    def row(label, key):
        b = f"{sum(s[key] for s in bd)} / {n}" if has_b else "n/a"
        return f"| {label} | {sum(s[key] for s in ca)} / {n} | {b} |"

    rows += [
        row("Hit inside a function the fix changed", "function_hit"),
        row("Hit on a line the fix changed", "line_hit"),
        row("Any rule inside a function the fix changed (looser)", "function_hit_any_rule"),
    ]
    if has_b:
        only_ca = sum(1 for r in head if r["canary_agent"]["function_hit"] and not r["bandit"]["function_hit"])
        only_b = sum(1 for r in head if r["bandit"]["function_hit"] and not r["canary_agent"]["function_hit"])
        rows += [
            f"| Function hit by this tool only | {only_ca} / {n} | {only_b} / {n} |",
            f"| Findings raised on the vulnerable files (all rules) | "
            f"{sum(s['findings_on_vulnerable_files'] for s in ca)} | "
            f"{sum(s['findings_on_vulnerable_files'] for s in bd)} |",
        ]
    rows += [
        "",
        f"After the fix, for the {fh} fixes canary-agent hits: "
        f"{after.get('no flag left', 0)} with no injection finding left in the changed "
        f"functions, {after.get('removed', 0)} where the fix deleted those functions, "
        f"{after.get('flag left', 0)} with a finding still there.",
    ]
    if triage_model:
        tp_any = sum(1 for s in ca if any(h.get("verdict") == "TP" for h in s["hits"]))
        left = [b for s in ca for b in s.get("left_after_fix", [])]
        fp = sum(1 for b in left if b.get("verdict") == "FP")
        rows += ["", f"Triage ({triage_model}): at least one hit called a true positive in "
                 f"{tp_any} / {fh} detected fixes; {fp} / {len(left)} findings left after "
                 "the fix called a false positive."]
    rules = Counter(h["rule_id"] for s in ca for h in s["hits"])
    rows += ["", "canary-agent rules behind the function hits: " +
             (", ".join(f"{k} ({v})" for k, v in rules.most_common()) or "none")]
    if has_b:
        brules = Counter(h["rule_id"] for s in bd for h in s["hits"])
        rows += ["", "bandit rules behind the function hits: " +
                 (", ".join(f"{k} ({v})" for k, v in brules.most_common()) or "none")]
    rows += ["", "## Misses by kind", "",
             "Each fix counts once, under the first matching class in this order: SQL,",
             "template, command, code execution.", "",
             "| Kind | Fixes | canary-agent misses | bandit hits among those misses |",
             "|---|---|---|---|"]
    for name, _ in KINDS:
        ks = [r for r in head if r["kind"] == name]
        miss = [r for r in ks if not r["canary_agent"]["function_hit"]]
        bh = sum(1 for r in miss if has_b and r["bandit"]["function_hit"]) if has_b else "n/a"
        rows.append(f"| {name} | {len(ks)} | {len(miss)} | {bh} |")
    rows += ["", "## Per fix", "",
             "| Advisories | Project | Kind | canary-agent function / line | After fix "
             "| bandit function / line | Functions the fix changed |",
             "|---|---|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: (r["broad"], r["advisories"][0]["cve"])):
        ids = ", ".join(a["cve"] or a["advisory"] for a in r["advisories"])
        tag = " (broad fix)" if r["broad"] else ""
        c = r["canary_agent"]
        b = r.get("bandit")
        bcell = f"{_yn(b['function_hit'])} / {_yn(b['line_hit'])}" if b else "n/a"
        funcs = ", ".join(f"`{x}`" for x in r["changed_functions"][:4])
        if len(r["changed_functions"]) > 4:
            funcs += f" (+{len(r['changed_functions']) - 4})"
        rows.append(f"| {ids}{tag} | {r['repo']} | {r['kind']} | "
                    f"{_yn(c['function_hit'])} / {_yn(c['line_hit'])} | "
                    f"{c.get('after_fix', '') if c['function_hit'] else ''} | {bcell} | {funcs} |")
    return "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True)
    ap.add_argument("--dataset", default=os.path.join(HERE, "dataset.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "results.json"))
    ap.add_argument("--md", default=os.path.join(HERE, "RESULTS.md"))
    ap.add_argument("--baseline", action="store_true", help="also run bandit on the same files")
    ap.add_argument("--triage", action="store_true", help="also run the triage model (uses MODEL_API_KEY)")
    ap.add_argument("--only", nargs="*", help="limit to these CVE or GHSA ids")
    args = ap.parse_args()

    # The scanned projects' own source can trip SyntaxWarnings (old escape
    # sequences) when the detectors parse it; they are noise here.
    warnings.filterwarnings("ignore", category=SyntaxWarning)
    # Without the canary binary, rescan.scan returns nothing and every fix would
    # look like a miss.
    if not shutil.which("canary"):
        sys.exit("canary-sast is not installed (pip install canary-sast==0.2.1)")
    if args.baseline and not shutil.which("bandit"):
        sys.exit("bandit is not installed (pip install bandit==1.8.6)")
    versions = tool_versions(args.baseline)

    with open(args.dataset, encoding="utf-8") as fh:
        entries = json.load(fh)["entries"]
    if args.only:
        entries = [e for e in entries if e["cve"] in args.only or e["advisory"] in args.only]
    results, model = [], ""
    try:
        for fix in group(entries):
            r = evaluate(fix, args.cache, args.baseline)
            results.append(r)
            c = r["canary_agent"]
            print(f"{r['advisories'][0]['cve'] or r['advisories'][0]['advisory']:<16} "
                  f"func={'Y' if c['function_hit'] else '-'} line={'Y' if c['line_hit'] else '-'} "
                  f"after={c.get('after_fix', '')}", file=sys.stderr)
        if args.triage:
            model = triage_queue(results)
    finally:
        for r in results:
            shutil.rmtree(r.pop("_work", ""), ignore_errors=True)
            for side in ("canary_agent", "bandit"):
                if side in r:
                    r[side].pop("_queue", None)
    if model:
        for r in results:
            r["triage_model"] = model
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump({"tools": versions, "fixes": results}, fh, indent=1)
        fh.write("\n")
    with open(args.md, "w", encoding="utf-8") as fh:
        fh.write(report(results, model, versions))
    print(f"-> {args.out}, {args.md}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
