"""Does letting the agent look around the repo beat one call with a fixed window?

Runs the same model on the same labelled findings in three modes and compares
them pairwise:

    snippet   one call, only the flagged line
    window    one call, 15 lines on each side (what run_eval.py measures)
    lookups   the agent loop: it may ask for definitions, callers or files
              in the scanned commit before deciding (context_agent.py)

    export MODEL_API_KEY=...        # never commit this
    python eval/compare_modes.py --cache /tmp/eval-git --limit 5   # smoke test
    python eval/compare_modes.py --cache /tmp/eval-git

It checks out ten public repos at the pinned commits, never runs their code,
and prints the number of model calls each mode made. Results land in
eval/modes_results.json as they come in, and a rerun resumes from there.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from build_windows import checkout
from run_eval import _metrics, _pct, row_to_finding

from canary_agent.config import Config
from canary_agent.context_agent import triage_with_lookups
from canary_agent.model_client import ModelClient
from canary_agent.triage import triage_finding

MODES = ("snippet", "window", "lookups")
DATASET = os.path.join(HERE, "labeled_with_context.json")
OUT = os.path.join(HERE, "modes_results.json")


class CountingClient(ModelClient):
    """ModelClient that counts the calls it sends."""

    calls = 0

    def _openai(self):
        api = super()._openai()
        if not getattr(api, "_counted", False):
            create = api.chat.completions.create

            def counted(*a, **kw):
                self.calls += 1
                return create(*a, **kw)

            api.chat.completions.create = counted
            api._counted = True
        return api


def judge(mode: str, row: dict, client: ModelClient, repo_root: str = "") -> dict:
    """One verdict. `fell_back` is True when the lookup loop failed and the
    answer is really a single call, so it cannot pass for an agent result."""
    finding = row_to_finding(row)
    before = client.calls
    if mode == "snippet":
        v = triage_finding(finding, client, row["snippet"])
    elif mode == "window":
        v = triage_finding(finding, client, row["code_context"])
    else:
        v = triage_with_lookups(finding, client, repo_root, row["code_context"])
    return {"mode": mode, "repo": row["repo"], "rule_id": finding.rule_id, "file": finding.file,
            "line": finding.line, "gold": row["gold"], "agent": v.label,
            "confidence": v.confidence, "exploitability": v.exploitability, "reason": v.reason,
            "calls": client.calls - before,
            "fell_back": mode == "lookups" and "(deep)" not in v.mode}


def mcnemar(only_a: int, only_b: int) -> float:
    """Exact two-sided McNemar test on the findings where the modes differ."""
    n = only_a + only_b
    if not n:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def compare(results: list, a: str, b: str) -> dict:
    """Paired comparison on the findings judged in both modes."""
    key = lambda r: (r["repo"], r["file"], r["line"], r["rule_id"])
    ra = {key(r): r["gold"] == r["agent"] for r in results if r["mode"] == a}
    rb = {key(r): r["gold"] == r["agent"] for r in results if r["mode"] == b}
    both = ra.keys() & rb.keys()
    only_a = sum(ra[k] and not rb[k] for k in both)
    only_b = sum(rb[k] and not ra[k] for k in both)
    return {"n": len(both), "only_a": only_a, "only_b": only_b, "p": mcnemar(only_a, only_b)}


def report(results: list) -> str:
    out = ["| Mode | Findings | Agreement | Precision | Recall | Abstained | Model calls |",
           "|---|---:|---:|---:|---:|---:|---:|"]
    present = [m for m in MODES if any(r["mode"] == m for r in results)]
    for mode in present:
        rs = [r for r in results if r["mode"] == mode]
        m = _metrics([(r["gold"], r["agent"]) for r in rs])
        out.append(f"| {mode} | {m['n']} | {m['agree']}/{m['n']} = {_pct(m['agree'] / m['n'])} | "
                   f"{_pct(m['precision'])} | {_pct(m['recall'])} | "
                   f"{sum(r['agent'] == '?' for r in rs)} | {sum(r['calls'] for r in rs)} |")
    out.append("")
    for a, b in (("snippet", "window"), ("window", "lookups")):
        if a in present and b in present:
            c = compare(results, a, b)
            out.append(f"{b} against {a}: {c['only_b']} findings right only with {b}, {c['only_a']} right "
                       f"only with {a}, exact McNemar p = {c['p']:.3f} (n = {c['n']}).")
    fell = sum(r["fell_back"] for r in results)
    if fell:
        out.append(f"\nWARNING: {fell} lookup run(s) failed and fell back to one call; "
                   "the lookups row is not a clean measure of the agent.")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache", required=True, help="directory for the pinned checkouts")
    ap.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    ap.add_argument("--limit", type=int, default=0, help="first N findings only")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()

    config = Config.from_env()
    if config.mock:
        print("compare_modes needs a real model: set MODEL_API_KEY. Mock verdicts would "
              "compare nothing.", file=sys.stderr)
        return 2
    client = CountingClient(config)
    rows = json.load(open(DATASET, encoding="utf-8"))
    rows = rows[:args.limit] if args.limit else rows

    done = {"model": config.model, "results": []}
    if os.path.exists(args.out):
        done = json.load(open(args.out, encoding="utf-8"))
        if done["model"] != config.model:
            print(f"{args.out} holds results for {done['model']}; move it or pass --out.", file=sys.stderr)
            return 2
    seen = {(r["mode"], r["repo"], r["file"], r["line"], r["rule_id"]) for r in done["results"]}

    for mode in args.modes:
        for i, row in enumerate(rows, 1):
            if (mode, row["repo"], row["file"], row["line"], row["rule_id"]) in seen:
                continue
            root = checkout(row["repo"], row["commit"], args.cache, full=True) if mode == "lookups" else ""
            r = judge(mode, row, client, root)
            done["results"].append(r)
            tmp = args.out + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(done, fh, indent=2)
            os.replace(tmp, args.out)
            print(f"  {mode:<8} [{i:>2}/{len(rows)}] {'ok  ' if r['gold'] == r['agent'] else 'DIFF'} "
                  f"{r['rule_id']:<16} label={r['gold']} agent={r['agent']} calls={r['calls']}")
    print("\n" + report(done["results"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
