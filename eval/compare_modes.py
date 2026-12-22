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
rerun resumes from there and tries again every finding whose lookups failed;
pass --out with a new file to start from zero.

    python eval/compare_modes.py --report    # rewrite eval/MODES.md, no key

Two things to keep in mind when reading the result. The lookup loop also has a
slightly longer system prompt and no JSON response format, so it differs from
the window mode in more than the lookups. And 77 findings can only show a large
effect: McNemar needs 6 findings against 0 to go under p = 0.05.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
from collections import Counter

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
SECOND = os.path.join(HERE, "second_look.json")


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


def dataset_id(raw: bytes) -> str:
    """Hash of the dataset, the same on Windows, where git may write CRLF."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()[:12]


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
           "rebuilt": 0, "rebuilt_before": 0, "rebuilt_after": 0, "rebuilt_flipped": 0}
    for r in window:
        k = (r["file"], r["line"], r["rule_id"])
        kind = "same" if texts[k] == now[k] else "rebuilt"
        out[kind] += 1
        out[kind + "_before"] += first[k] == r["gold"]
        out[kind + "_after"] += r["agent"] == r["gold"]
        out["flipped" if kind == "same" else "rebuilt_flipped"] += first[k] != r["agent"]
    return out


def second_look(results: list) -> list:
    """The same verdicts, scored against the labels of second_look.json where
    it has one."""
    with open(SECOND, encoding="utf-8") as fh:
        new = {key(f): f for f in json.load(fh)["findings"]}
    for r in results:
        if key(r) in new:
            assert new[key(r)]["first"] == r["gold"], key(r)
    return [dict(r, gold=new[key(r)]["second"]) if key(r) in new else r for r in results]


def render(done: dict) -> str:
    """MODES.md. Facts only, all of them from the data: what they may mean is
    written by hand in EVAL.md."""
    results = done["results"]
    by_mode = {m: {key(r): r for r in results if r["mode"] == m} for m in MODES}
    window, lookups = by_mode["window"], by_mode["lookups"]
    if not window or any(d.keys() != window.keys() for d in by_mode.values()):
        raise SystemExit("the run is not complete: every mode needs the same findings")
    if any(r["fell_back"] for r in results):
        raise SystemExit("some lookup runs fell back to one call: run them again first")

    right = lambda r: r["agent"] == r["gold"]
    differ = [k for k in window if right(window[k]) != right(lookups[k])]
    lost = [k for k in differ if right(window[k])]
    silent = [k for k in lost if lookups[k]["agent"] == "?"]
    vs, snip = compare(results, "window", "lookups"), compare(results, "snippet", "window")
    without = mcnemar(len(lost) - len(silent), vs["only_b"])
    first = against_first_run(list(window.values()))
    count = lambda i: ", ".join(f"{name} ({n})" for name, n in Counter(k[i] for k in lost).most_common())

    w = ["# One line, a window, or an agent that looks around?", "",
         "Generated by `python eval/compare_modes.py --report` from `modes_results.json`; do not edit by "
         f"hand. Model `{done['setup']['model']}`, temperature 0, one run, {len(window)} findings from "
         f"{len({k[0] for k in window})} repos. Labels are first-pass labels, not yet confirmed by a human "
         "reviewer. What this may mean, and what it cannot show: [`EVAL.md`](EVAL.md).", "",
         "- **snippet**: the flagged line alone",
         "- **window**: the 15 lines before and after it",
         "- **lookups**: the window, and the model may ask for definitions, callers or files of the repo", "",
         report(results).split("\n\n")[0], "",
         "| Compared | Right only with the first | Right only with the second | Exact McNemar |", "|---|---:|---:|---:|",
         f"| window, snippet | {snip['only_b']} | {snip['only_a']} | {_p(snip['p'])} |",
         f"| window, lookups | {vs['only_a']} | {vs['only_b']} | {_p(vs['p'])} |",
         *([f"| window, lookups, leaving out the {len(silent)} where the lookups gave no verdict | "
            f"{vs['only_a'] - len(silent)} | {vs['only_b']} | {_p(without)} |"] if silent else []), "",
         "The test counts each finding as independent. Findings from one repo are not, so the real "
         "uncertainty is larger.", "",
         "## By rule and label", "", by_rule(results), "",
         "## Where window and lookups differ", "",
         *([f"Findings the window gets right and the lookups do not, by rule: {count(3)}. "
            f"By repo: {count(0)}.", ""] if lost else []),
         "| Finding | Rule | Label | window | lookups |", "|---|---|---|---|---|"]
    for k in differ:
        w.append(f"| `{k[0]}` `{k[1]}:{k[2]}` | {k[3]} | {window[k]['gold']} | {window[k]['agent']} | {lookups[k]['agent']} |")
    w += ["", "`?` is no verdict: an abstention, or a reply that could not be read.", "",
          *second_look_section(results, set(differ)),
          "## The window against the first live run", "",
          "| Text shown to the model | Findings | Right in the first run | Right now | Verdict changed |",
          "|---|---:|---:|---:|---:|",
          f"| the same in both runs | {first['same']} | {first['same_before']} | {first['same_after']} | {first['flipped']} |",
          f"| rebuilt from the scanned commit | {first['rebuilt']} | {first['rebuilt_before']} | "
          f"{first['rebuilt_after']} | {first['rebuilt_flipped']} |", ""]
    return "\n".join(w)


def second_look_section(results: list, disputed: set) -> list:
    with open(SECOND, encoding="utf-8") as fh:
        found = json.load(fh)["findings"]
    if {key(f) for f in found} != disputed:
        raise SystemExit("second_look.json is about other findings than this run disputes")
    again = second_look(results)
    vs = compare(again, "window", "lookups")
    w = ["## A second look at them", "",
         f"The source of these {len(found)} was read again, following the output to where it is used, by an "
         "assistant and not yet confirmed by a person. "
         f"{sum(f['first'] != f['second'] for f in found)} labels change. Who read them, and by which rule: "
         "[`second_look.json`](second_look.json). The headline keeps the first labels: only disputed "
         "findings were read again, so a score on the new ones is not a fair measure.", "",
         "| Finding | First label | Second look | Why |", "|---|---|---|---|"]
    for f in found:
        mark = "**" if f["first"] != f["second"] else ""
        w.append(f"| `{f['repo']}` `{f['file']}:{f['line']}` | {f['first']} | {mark}{f['second']}{mark} | {f['reason']} |")
    agree = {m: sum(r["agent"] == r["gold"] for r in again if r["mode"] == m) for m in ("window", "lookups")}
    broad = [dict(r, gold="TP") if key(r) in disputed and r["rule_id"] == "CANARY-GR-001"
             and not r["file"].endswith("legacy/graph.py") else r for r in results]
    wide = compare(broad, "window", "lookups")
    right = {m: sum(r["agent"] == r["gold"] for r in broad if r["mode"] == m) for m in ("window", "lookups")}
    return w + ["", f"With these labels: window {agree['window']}/{vs['n']}, lookups {agree['lookups']}/{vs['n']}. "
                f"{vs['only_a']} right only with the window, {vs['only_b']} only with the lookups, exact McNemar {_p(vs['p'])}.", "",
                "It depends on how the rule is read. If any unfiltered output that reaches a caller counts, and only "
                f"the disputed findings are read that way, all the GR-001 ones but `legacy/graph.py`, which has a schema, are true: window {right['window']}/{vs['n']}, "
                f"lookups {right['lookups']}/{vs['n']}, {wide['only_a']} against {wide['only_b']}, {_p(wide['p'])}.", ""]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache", help="directory for the pinned checkouts")
    ap.add_argument("--report", action="store_true", help="write MODES.md from the saved results (printed instead with another --out)")
    ap.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    ap.add_argument("--limit", type=int, default=0, help="first N findings only")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()
    if args.report:
        with open(args.out, encoding="utf-8") as fh:
            text = render(json.load(fh))
        if os.path.abspath(args.out) != OUT:   # someone's own run: leave MODES.md alone
            print(text)
            return 0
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
             "dataset": dataset_id(raw),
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
