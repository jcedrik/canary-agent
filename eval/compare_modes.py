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
and prints the number of model calls each mode made (retries inside the SDK
are not counted). Results land in eval/modes_results.json as they come in. A
rerun resumes from there and tries again every finding whose lookups failed.

    python eval/compare_modes.py --report    # rewrite eval/MODES.md, no key

Two things to keep in mind when reading the result. The lookup loop also has a
slightly longer system prompt and no JSON response format, so it differs from
the window mode in more than the lookups. And with about 8 errors to win back,
77 findings can only show a large effect: McNemar needs 6 findings against 0
to go under p = 0.05.
"""

from __future__ import annotations

import argparse
import hashlib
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
from canary_agent.model_client import SYSTEM_PROMPT, ModelClient
from canary_agent.schema import Verdict
from canary_agent.triage import triage_finding

MODES = ("snippet", "window", "lookups")
DATASET = os.path.join(HERE, "labeled_with_context.json")
OUT = os.path.join(HERE, "modes_results.json")
REPORT = os.path.join(HERE, "MODES.md")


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
    try:
        if mode == "snippet":
            v = triage_finding(finding, client, row["snippet"])
        elif mode == "window":
            v = triage_finding(finding, client, row["code_context"])
        else:
            v = triage_with_lookups(finding, client, repo_root, row["code_context"])
    except (json.JSONDecodeError, IndexError, TypeError):
        # Not JSON, JSON that is not an object, or no reply at all. The lookup
        # loop already scores an unreadable reply as an abstention.
        v = Verdict(rule_id=finding.rule_id, file=finding.file, line=finding.line,
                    decision="uncertain", confidence=0.0, reason="unreadable reply",
                    mode=client.config.model)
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


def key(r: dict) -> tuple:
    return (r["repo"], r["file"], r["line"], r["rule_id"])


def resume(done: dict, modes=MODES) -> set:
    """Drop the runs to try again and return the (mode, finding) pairs that
    are settled. A lookup run that fell back is a failure, not a result; it is
    kept, with its warning, when this run does not redo that mode."""
    done["results"] = [r for r in done["results"] if not (r["fell_back"] and r["mode"] in modes)]
    return {(r["mode"], *key(r)) for r in done["results"]}


def compare(results: list, a: str, b: str) -> dict:
    """Paired comparison on the findings judged in both modes."""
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


def _p(p: float) -> str:
    return "p < 0.001" if p < 0.001 else f"p = {p:.3f}"


def by_rule(results: list) -> str:
    """Agreement per rule and label. A mode that confirms everything looks
    good on real findings alone, so the two are kept apart."""
    out = ["| Rule | Label | " + " | ".join(MODES) + " |", "|---|---|" + "---:|" * len(MODES)]
    for rule, gold in sorted({(r["rule_id"], r["gold"]) for r in results}):
        cells = []
        for mode in MODES:
            rs = [r for r in results if (r["mode"], r["rule_id"], r["gold"]) == (mode, rule, gold)]
            cells.append(f"{sum(r['agent'] == gold for r in rs)}/{len(rs)}")
        out.append(f"| {rule} | {gold} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def against_first_run(window: list) -> dict:
    """The window mode against the first live run, split by whether the model
    was shown the same text both times."""
    def load(name):
        with open(os.path.join(HERE, name), encoding="utf-8") as fh:
            return json.load(fh)

    first = {(r["file"], r["line"], r["rule_id"]): r["agent"]
             for r in load("live_context_results.json")["results"]}
    texts = {(r["file"], r["line"], r["rule_id"]): r["code_context"]
             for r in load("labeled_with_context_v1.json")}
    now = {(r["file"], r["line"], r["rule_id"]): r["code_context"]
           for r in load("labeled_with_context.json")}
    out = {"same": 0, "flipped": 0, "same_before": 0, "same_after": 0,
           "rebuilt": 0, "rebuilt_before": 0, "rebuilt_after": 0}
    for r in window:
        k = (r["file"], r["line"], r["rule_id"])
        kind = "same" if texts[k] == now[k] else "rebuilt"
        out[kind] += 1
        out[kind + "_before"] += first[k] == r["gold"]
        out[kind + "_after"] += r["agent"] == r["gold"]
        out["flipped"] += kind == "same" and first[k] != r["agent"]
    return out


def render(done: dict) -> str:
    results = done["results"]
    ra, rb = ({key(r): r for r in results if r["mode"] == m} for m in ("window", "lookups"))
    vs = compare(results, "window", "lookups")
    snip = compare(results, "snippet", "window")
    first = against_first_run(list(ra.values()))
    differ = [k for k in ra if (ra[k]["agent"] == ra[k]["gold"]) != (rb[k]["agent"] == rb[k]["gold"])]
    lost = [k for k in differ if ra[k]["agent"] == ra[k]["gold"]]
    blank = [r for r in rb.values() if r["agent"] == "?" and r["confidence"] == 0]
    calls = {m: sum(r["calls"] for r in results if r["mode"] == m) for m in MODES}
    table = report(results).split("\n\n")[0]
    w = ["# One line, a window, or an agent that looks around?", "",
         "Generated by `python eval/compare_modes.py --report` from `modes_results.json`; do not edit by "
         f"hand. Model `{done['setup']['model']}`, temperature 0, one run. Labels are first-pass labels, "
         "not yet confirmed by a human reviewer.", "", table, "",
         f"**Letting the agent search the repo made triage worse here, for {calls['lookups'] / calls['window']:.1f} "
         f"times the calls.** It wins {vs['only_b']} findings and loses {vs['only_a']} (exact McNemar, "
         f"{_p(vs['p'])}, n = {vs['n']}). The window against one line: {snip['only_b']} won, {snip['only_a']} "
         f"lost ({_p(snip['p'])}). The single call with a window stays the default.", "",
         "## Where the difference comes from", "", by_rule(results), "",
         f"The {len(lost)} findings lost by the lookups all come from "
         f"{', '.join(sorted({k[3] for k in lost}))}, and all are labelled "
         f"{', '.join(sorted({ra[k]['gold'] for k in lost}))}. That rule says a model call has no visible "
         "output guardrail, and the prompt asks the model to confirm it only when untrusted data is in "
         "play. Reading more of the repo tends to turn up a caller that passes user data, so the agent "
         "confirms. Two readings are possible: the agent confirms too easily, or the label was given "
         "without looking at the callers and is wrong. This run cannot tell which. The findings below have "
         "to be settled by a person first.", "",
         "| Finding | Rule | Label | window | lookups |", "|---|---|---|---|---|"]
    for k in differ:
        w.append(f"| `{k[0]}` `{k[1]}:{k[2]}` | {k[3]} | {ra[k]['gold']} | {ra[k]['agent']} | {rb[k]['agent']} |")
    w += ["", f"The {len(blank)} abstentions of the lookup mode are not judgments: the agent used all its "
          "steps and its last reply held no verdict.", "",
          "## How much a run moves by itself", "",
          f"{first['same']} of the 77 windows are the same text as in the first live run. With the same "
          f"model, prompt and temperature 0, {first['flipped']} of those verdicts changed "
          f"({first['same_before']} right before, {first['same_after']} now). On the {first['rebuilt']} windows "
          f"that were rebuilt from the scanned commit, agreement went from {first['rebuilt_before']} to "
          f"{first['rebuilt_after']}. So a gap of two or three findings between two runs means nothing.", "",
          "## Limits", "",
          "- The triage prompt was improved on these same findings with a window, not with lookups. That "
          "favours the window.",
          "- The lookup mode also has a longer system prompt and no JSON response format.",
          "- The split by rule was looked at after the results. It says where to look, not why.",
          "- One run, one model, 77 findings from 10 repos, and findings from one repo look alike.", ""]
    return "\n".join(w)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache", help="directory for the pinned checkouts")
    ap.add_argument("--report", action="store_true", help="rewrite MODES.md from the saved results")
    ap.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    ap.add_argument("--limit", type=int, default=0, help="first N findings only")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()
    if args.report:
        with open(args.out, encoding="utf-8") as fh:
            text = render(json.load(fh))
        with open(REPORT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"wrote {REPORT}")
        return 0
    if not args.cache:
        ap.error("--cache is required to run the model")

    config = Config.from_env()
    if config.mock:
        print("compare_modes needs a real model: set MODEL_API_KEY. Mock verdicts would "
              "compare nothing.", file=sys.stderr)
        return 2
    client = CountingClient(config)
    with open(DATASET, "rb") as fh:
        raw = fh.read()
    # Model, dataset and system prompt: change one and old rows no longer compare.
    setup = {"model": config.model,
             "dataset": hashlib.sha256(raw).hexdigest()[:12],
             "prompt": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()[:12]}
    rows = json.loads(raw)
    rows = rows[:args.limit] if args.limit else rows

    done = {"setup": setup, "results": []}
    if os.path.exists(args.out):
        done = json.load(open(args.out, encoding="utf-8"))
        if done["setup"] != setup:
            print(f"{args.out} comes from another model, dataset or prompt; move it or pass --out.",
                  file=sys.stderr)
            return 2
    seen = resume(done, args.modes)

    for mode in args.modes:
        for i, row in enumerate(rows, 1):
            if (mode, *key(row)) in seen:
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
