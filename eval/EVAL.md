# Triage evaluation: muse-spark vs first-pass labels

**What this measures.** canary-agent's triage step reads each canary finding
with its surrounding code and answers two independent questions: is the
vulnerable data flow real (true/false positive), and what is its blast radius
(exploitability). This evaluates both against 77 findings labelled TP/FP in a
first pass while building canary's benchmark (`labels.csv`, assistant-reviewed,
not yet confirmed by a human reviewer), across 10 public LLM-application repos.

**What the model was shown in this run.** In 64 of 77 findings, exactly the code
that canary scanned. In 7, a window from another version of the file. In 6, one
line with no context. That was found after the run. Six of the 8 errors are in
those 13 findings: see [`ERRORS.md`](ERRORS.md).

Model: `muse-spark-1.3`, temperature 0, prompt in `canary_agent/model_client.py`.
The run used `labeled_with_context_v1.json`; per-finding verdicts are in
`live_context_results.json`. `labeled_with_context.json` is the same 77 findings
with every window rebuilt at the scanned commit (`build_windows.py`); 64 windows
are byte for byte the same. The numbers below are the published run, not a run
on the rebuilt set.
Run again: `python eval/run_eval.py --dataset eval/labeled_with_context.json`.

## Headline (live, muse-spark-1.3, 77 findings)

| Metric | Value |
|---|---:|
| Agreement with the labels | **69/77 = 90%** |
| Precision (of what it confirms, how much is real) | **39/41 = 95%** |
| Recall (of real TPs, how many it caught) | 39/44 = 89% |
| F1 | **92%** |
| False confirmations (gold FP called TP) | 2 |

**High-signal rules only** (prompt injection, PII in logs and the two SEC-005
key findings, so everything but the GR-001 advisory): **precision 97%, recall 91%**, 88%
agreement. On prompt injection and PII alone (38 findings): 32/32 precision,
32/35 = 91% recall, 35/38 = 92% agreement.

| Rule | Agreement | Precision | Recall |
|---|---:|---:|---:|
| CANARY-PI-001 (prompt injection) | 91% | 100% | 90% |
| CANARY-PI-002 (prompt injection, JS/TS) | 100% | 100% | 100% |
| CANARY-PII-001 (PII in logs) | 100% | 100% | 100% |
| CANARY-GR-001 (advisory, ~24% precision) | 92% | 88% | 78% |
| CANARY-SEC-005 (generic key, n=2, weak) | 0% | 0% | — |

## Two axes, judged independently

Early versions merged "is it real" with "how bad is it," which made the agent
call low-impact-but-real injections false positives and crashed recall to 37%.
Separating the two fixed it:

- **decision** (true/false positive): is the vulnerable data flow genuinely
  present? A real finding with a small blast radius is still a true positive.
- **exploitability** (blast radius), rated separately:

| Class | Confirmed findings |
|---|---:|
| reaches_tool_or_shell | 5 |
| reaches_secret_or_exfil | 1 |
| self_output_only | 34 |
| not_applicable | 1 |

This is what a security reviewer actually wants: not just "is it a finding," but
"patch these 6 first — untrusted data reaches a tool or a secret."

### Presence rules vs absence-of-control rules

A second distinction mattered. Rules that flag the **presence** of a bad flow
(injection, excessive agency, leaked key, PII) are true positives when that flow
is real. The **absence-of-control** rule GR-001 ("LLM call with no visible
guardrail") is true only when the missing control plausibly matters — untrusted
or sensitive data is actually in play — because "no guardrail" is true of almost
every model call. Teaching the agent that difference raised GR-001 agreement
from 49% to 92% without touching the high-signal rules.

## Agentic context lookups

When a one-line snippet is not enough to tell whether a variable is
user-controlled, the agent fetches more context itself (`canary_agent/context_agent.py`):
it calls a `fetch_context` tool to find where a symbol is defined or who calls a
function, across files, then decides. On the multi-file demo it took 5 lookups
to trace `request.args.get("q")` in `web.py` into `summarize(q)` and confirm the
prompt-injection flow it could not have judged from `summarizer.py` alone.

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

`compare_modes.py` runs the same findings in three modes (one line, a 15-line
window, the lookup loop with the repo checked out at the scanned commit) and
compares them pairwise with an exact McNemar test, counting model calls. The
lookup loop also differs by a longer system prompt and no JSON response format.
It has not been run: it needs a model key, and there is no result to report yet.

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
- Recall is 89%: a precision-first gate, not a complete reviewer.
- SEC-005 (generic `api_key`) is a weak rule; with n=2 here (one confirmed, one
  abstention, both labelled false) it is noise, and canary rates it low-value.
- 6/77 findings were judged from a one-line snippet and 7/77 on a window from
  another version of the file. The live run has not been repeated since the fix.

## Takeaway

On prompt injection and PII findings, muse-spark triage confirmed 32 and all 32
are labelled real, out of 35 (91% recall, first-pass labels, not held out), and ranks confirmed issues
by exploitability. Most of its errors here were made on evidence that was wrong
or missing, so the next gain is a clean rerun, not a better prompt.
