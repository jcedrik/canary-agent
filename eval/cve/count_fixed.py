"""How much of what the SQL, template and shell rules find is still there after
the fix?

For every headline fix (not broad) in dataset.json, this scans the files the
fix changed with `canary_agent.injection_rules` twice: as they were before the
fix and as they are after it. A finding that survives the fix is not
automatically a false positive (many SQL fixes keep the f-string and add an
allow-list), but a rule whose findings mostly survive is not telling a fixed
query from a vulnerable one; that is the triage model's job.

It also reads results.json (written by run_cve.py) and counts, among the fixes
the new rules hit inside a changed function, how many still have a finding of
those rules inside the changed functions after the fix.

Offline once the git cache exists (run_cve.py fills it); nothing is executed.

    python eval/cve/count_fixed.py --cache /tmp/cve-git
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import warnings
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)

from build_dataset import GITHUB, _fetch, _repo_dir  # noqa: E402
from run_cve import _show, group  # noqa: E402
from canary_agent import injection_rules  # noqa: E402

NEW_RULES = ("CANARY-SQL-001", "CANARY-SSTI-", "CANARY-SHELL-001")


def count(fixes, cache: str):
    vuln, fixed = Counter(), Counter()
    for fx in fixes:
        repo_dir = _repo_dir(cache, fx["repo"], GITHUB)
        if subprocess.run(["git", "-C", repo_dir, "cat-file", "-e", fx["fix_commit"]],
                          capture_output=True).returncode != 0 \
                and not _fetch(repo_dir, fx["fix_commit"]):
            raise RuntimeError(f"cannot fetch {fx['repo']}@{fx['fix_commit']}")
        for spec in fx["files"]:
            for commit, side in ((fx["vulnerable_commit"], vuln), (fx["fix_commit"], fixed)):
                src = _show(repo_dir, commit, spec["path"])
                if src is None:
                    continue  # the fix deleted or moved the file
                for f in injection_rules.scan_source(src, spec["path"]):
                    side[f["rule_id"]] += 1
    return vuln, fixed


def still_flagged(results_path: str):
    """(fixes hit by a new rule, of those still flagged by a new rule after the fix)."""
    with open(results_path, encoding="utf-8") as fh:
        fixes = [r for r in json.load(fh)["fixes"] if not r["broad"]]
    hit = [r for r in fixes
           if any(h["rule_id"].startswith(NEW_RULES) for h in r["canary_agent"]["hits"])]
    left = [r for r in hit
            if any(h["rule_id"].startswith(NEW_RULES)
                   for h in r["canary_agent"].get("left_after_fix", []))]
    return len(hit), len(left)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True)
    ap.add_argument("--dataset", default=os.path.join(HERE, "dataset.json"))
    ap.add_argument("--results", default=os.path.join(HERE, "results.json"))
    args = ap.parse_args()
    warnings.filterwarnings("ignore", category=SyntaxWarning)

    with open(args.dataset, encoding="utf-8") as fh:
        fixes = [fx for fx in group(json.load(fh)["entries"]) if not fx["broad"]]
    vuln, fixed = count(fixes, args.cache)
    print(f"{len(fixes)} headline fixes, files the fix changed, file level\n")
    print("| Rule | Before the fix | After the fix |")
    print("|---|---|---|")
    for rule in sorted(set(vuln) | set(fixed)):
        print(f"| {rule} | {vuln[rule]} | {fixed[rule]} |")
    print(f"| all | {sum(vuln.values())} | {sum(fixed.values())} |")
    if os.path.exists(args.results):
        n_hit, n_left = still_flagged(args.results)
        print(f"\nFixes hit by these rules inside a changed function: {n_hit}; "
              f"still flagged by them in the changed functions after the fix: {n_left}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
