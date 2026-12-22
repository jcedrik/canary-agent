# Triage evaluation: muse-spark vs first-pass labels

**What this measures.** canary-agent's triage step reads each canary finding
with its surrounding code and answers two independent questions: is the
vulnerable data flow real (true/false positive), and what is its blast radius
(exploitability). This evaluates both against 77 findings labelled TP/FP in a
first pass while building canary's benchmark (`labels.csv`, assistant-reviewed,
not yet confirmed by a human reviewer), across 10 public LLM-application repos.

**What the model was shown.** Every finding with the 15 lines before and after
the flagged line, read at the commit canary scanned (`build_windows.py`).

Model: `muse-spark-1.3`, temperature 0, prompt in `canary_agent/model_client.py`.
Dataset: `labeled_with_context.json`. Per-finding verdicts: `modes_results.json`,
mode `window`. Run again: `python eval/run_eval.py --dataset
eval/labeled_with_context.json`, or all three modes with `compare_modes.py
--out new.json`.

## Headline (live, muse-spark-1.3, 77 findings)

| Metric | Value |
|---|---:|
| Agreement with the labels | **72/77 = 94%** |
| Precision (of what it confirms, how much is real) | **42/45 = 93%** |
| Recall (of real TPs, how many it caught) | 42/44 = 95% |
| F1 | **94%** |
| False confirmations (gold FP called TP) | 3 |

On everything but the GR-001 advisory (40 findings): 39/40 agreement, 35/36
precision, 35/35 recall. The one error is a SEC-005 key finding.

| Rule | Agreement | Precision | Recall |
|---|---:|---:|---:|
| CANARY-PI-001 (prompt injection) | 33/33 | 31/31 | 31/31 |
| CANARY-PI-002 (prompt injection, JS/TS) | 2/2 | 2/2 | 2/2 |
| CANARY-PII-001 (PII in logs) | 3/3 | 2/2 | 2/2 |
| CANARY-GR-001 (advisory, ~24% precision) | 33/37 | 7/9 | 7/9 |
| CANARY-SEC-005 (generic key, n=2, weak) | 1/2 | 0/1 | no real one |

### The first live run

The first run gave 69/77 = 90% agreement, 39/41 = 95% precision and 39/44 = 89%
recall. It used `labeled_with_context_v1.json`, where 7 windows came from
another version of the file and 6 findings had one line and no context; 6 of its
8 errors were among those 13. Verdicts: `live_context_results.json`, error by
error: [`ERRORS.md`](ERRORS.md). Between the two runs the 13 rebuilt windows went
from 7 right to 11, and 3 of the 64 unchanged windows got another verdict (62
right, then 61). So the 3 findings between 90% and 94% fit the corrected windows,
and a rerun alone could also move the score by about that much.

## Two axes, judged independently

Early versions merged "is it real" with "how bad is it," which made the agent
call low-impact-but-real injections false positives and crashed recall to 37%.
Separating the two fixed it:

- **decision** (true/false positive): is the vulnerable data flow genuinely
  present? A real finding with a small blast radius is still a true positive.
- **exploitability** (blast radius), rated separately:

| Class | Confirmed findings |
|---|---:|
| reaches_tool_or_shell | 3 |
| reaches_secret_or_exfil | 2 |
| self_output_only | 39 |
| not_applicable | 1 |

This is what a security reviewer actually wants: not just "is it a finding," but
"patch these 5 first: untrusted data reaches a tool or a secret."

### Presence rules vs absence-of-control rules

A second distinction mattered. Rules that flag the **presence** of a bad flow
(injection, excessive agency, leaked key, PII) are true positives when that flow
is real. The **absence-of-control** rule GR-001 ("LLM call with no visible
guardrail") is true only when the missing control plausibly matters — untrusted
or sensitive data is actually in play — because "no guardrail" is true of almost
every model call. Teaching the agent that difference raised GR-001 agreement
from 49% to 92% in the first run without touching the high-signal rules.

## Agentic context lookups

When a one-line snippet is not enough to tell whether a variable is
user-controlled, the agent fetches more context itself (`canary_agent/context_agent.py`):
it calls a `fetch_context` tool to find where a symbol is defined or who calls a
function, across files, then decides. On the multi-file demo it took 5 lookups
to trace `request.args.get("q")` in `web.py` into `summarize(q)` and confirm the
prompt-injection flow it could not have judged from `summarizer.py` alone. One
demo is not a measure: over the 77 findings the lookups show no gain over a
single call (see below).

## Correction: these were not label errors

This section used to say the agent had caught three wrong labels, "confirmed
against the source". They were checked against the wrong source. At the commit
canary scanned:

| Finding | Rule | What this eval showed | What canary scanned |
|---|---|---|---|
| `_toolset.py:703` | GR-001 | a docstring | `result = await self._by_name[agent_name].agent.run(` |
| `_capability.py:168` | GR-001 | a parameter default | `result = await advisor_agent.run(` |
| `_summarizing_compaction.py:718` | PI-001 | a field docstring | `prompt = (`, which interpolates the previous summary |

The labels are about the scanned code, and nothing here shows they are wrong
(they are still to be confirmed, like the other 74). The agent was right about
the text it was given, at 0.98 to 0.99 confidence, but it was other code: a file at another
commit has other code on line 718. A model cannot notice that. The harness has
to, so `build_windows.py` now reads every file at its pinned commit and stops
if the flagged line does not hold the scanned snippet.

## One call or an agent?

`compare_modes.py` runs the same findings in three modes (one line, 15 lines on
each side, the lookup loop with the repo checked out at the scanned commit) and
compares them pairwise with an exact McNemar test, counting model calls. All the
figures, generated from the verdicts: [`MODES.md`](MODES.md).

One line: 42/77. Window: 72/77. Lookups: 64/77, for 222 calls instead of 77.
Against the window the lookups win 2 findings and lose 10 (p = 0.039); one of the
10 is a reply with no verdict, and without it p = 0.065.

All 10 are GR-001 findings labelled false. That rule says a model call has no
visible output guardrail, and the prompt asks the model to confirm it only when
untrusted data is in play. In 9 of the 10 the reason it gives is that the
messages can carry user data; the other has no reason. Two readings were possible:
it confirms too easily, or the label was given without looking further than the
call and is wrong.

It was some of both. The 12 disputed findings were read again in the source with
one written rule: true when text a user controls goes in and the raw output is
executed with nothing that checks what it says. An assistant did it, knowing which
findings were disputed, and no person has confirmed it
([`second_look.json`](second_look.json)). Of the 10, 5 labels turn true: vanna runs
the SQL or the chart code that comes back, in its old classes (the code part is
public as CVE-2024-5565) and, when
the SQL tool is registered, in its new agent. The other 5 stay false. One label in
the other direction turns false too.

With these labels it is 68/77 for the window and 67/77 for the lookups, 6 findings
against 5, p = 1.000. It depends on the rule: if any unfiltered output that
reaches a caller counts, on the same disputed findings, the lookups come out ahead,
72 to 63. The other GR-001 findings were not read again, and many are the same kind
of adapter.

So the lookups cost 2.9 times the calls and show no clear gain, and this set
cannot say which mode is better. It does say that a rule about a missing control
needs a written definition before anyone measures against it.

What it cannot show:

- The triage prompt was improved on these same findings, with a window and no
  lookups. That favours the window.
- The lookup loop also has a longer system prompt, no JSON response format, and
  at most 4 turns before it must answer.
- With the first labels the window makes 5 errors. Even perfect lookups would win
  5 to 0, p = 0.0625, so with them this set could show the lookups to be worse,
  never better.
- 6 of the 10 come from one repo, and the test counts them as independent.
- One run, one model.

## Growing the labeled set (provenance)

`labels.csv` is a **first-pass** set: a single reviewer's call, assistant-reviewed,
every row noted "to confirm." That is enough to iterate on, not to claim a
benchmark on. The credible path is an expert confirming each candidate, so the
repo ships the workflow rather than fabricated labels:

```
# review candidates one at a time, with code context, and record your verdict
python eval/label.py --source eval/labeled_with_context.json --out eval/labels_expert.csv
# pull from the wider wild pool (119 findings across 10 repos) instead
python eval/label.py --source eval/wild_findings.json --out eval/labels_expert.csv
# then evaluate against only what you confirmed
python eval/run_eval.py --labels eval/labels_expert.csv
```

`label.py` is resumable, shows the first-pass suggestion **without** treating it
as truth, and marks every row it writes `provenance=expert`. The candidate pool
(`labels.csv` + `wild_findings.json`) is larger than the 77 scored above; the
confirmed set grows as the expert works through it. Numbers in this document are
against the 77-finding first-pass set and are labeled as such — they do not
silently absorb unconfirmed candidates.

## Honest limitations

- The prompt was improved on these same findings (GR-001 went from 49% to 92%
  that way), so the score is not held out, and findings from one repo look alike.
- Labels are a single first pass, assistant-reviewed and marked "to confirm".
  None is confirmed yet.
- 2 of the 44 findings labelled real are rejected (both GR-001).
- One run. Three verdicts out of 64 changed between two runs on the same text.
- The tool now masks secrets before it sends code (`context.py`). This run did not:
  2 of the 77 windows would be different, the two SEC-005 findings. What that does
  to their verdicts is not measured.
- SEC-005 (generic `api_key`) is a weak rule; with n=2 here (both labelled false,
  one confirmed) it is noise, and canary rates it low-value.

## Takeaway

On prompt injection and PII findings the triage agrees with all 38 labels
(first-pass labels, prompt tuned on the same findings, not held out), and it
ranks confirmed issues by exploitability. How the code is shown matters more
than anything else measured here: 15 lines on each side beat the flagged line
alone by 30 findings. What is left is mostly GR-001, where the next step is a
person settling the labels.
