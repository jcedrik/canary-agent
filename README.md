# canary-agent

**An AI triage-and-fix agent for LLM application security.** Built for the
Meta Global AI Developer Hackathon (Oct 27 - Nov 4, 2026), Indie track.

![The AI/LLM attack surface canary-agent defends, generated with Meta's Muse Image](docs/threat_surface.png)

AI agents now write a growing share of production code, and they introduce
exactly the failure modes classic tools miss: prompt injection, excessive
agency, leaked keys, unvalidated model output. `canary-agent` reads those
findings, uses **Muse Spark** to decide which are real and why, writes a fix,
and proves the fix works by re-running the scanner. The model proposes; the
deterministic scanner disposes.

## What is new here, and what is not

> **Disclosure (Indie track, "new work only").** The detection engine is
> [**canary**](https://github.com/jcedrik/canary) (`canary-sast` on PyPI, MIT),
> written and published *before* the hackathon. It is used here as an
> off-the-shelf input: `canary-agent` consumes canary's JSON findings. **Every
> line in this repository is new work built during the hackathon:** the Muse
> Spark triage, the fix-and-verify loop, the evaluation against labelled findings,
> and the Muse Code MCP server. The demo video shows only this new layer.

## The agent

```
canary findings ──► triage (Muse Spark) ──► fix (Muse Spark) ──► re-scan (canary)
                      true/false positive      patch on a           verified?
                      + reason                 scratch copy          keep / retry
```

1. **Triage.** For each finding, Muse Spark reads the code window and returns a
   structured verdict: true positive or false positive, a confidence, and a
   reason. (`canary_agent/triage.py`)
2. **Fix and verify.** For a confirmed finding, the model writes a patch,
   canary re-scans, and the patch is kept only if the finding is gone and no
   new one appears. It also runs the project's own tests after a fix and keeps
   the patch only if they still pass. (`canary_agent/loop.py`, `verify_tests.py`)
3. **Scan-as-you-code.** An MCP server exposes the scanner to Muse Code, so the
   coding agent checks a block *before it saves it*. (`canary_agent/mcp_server.py`)

## Deterministic detectors, not just the model

The triage model is the headline, but the agent does not trust it blindly. On
top of canary's findings, `canary-agent` runs its own deterministic AST
detectors and merges everything into one scan (`rescan.scan_all`):

- **Taint** (`taint.py`) follows untrusted data - `input()`, `request.*`,
  `sys.argv`, an agent tool's own parameters - through assignments and string
  building to a dangerous sink (`eval`/`exec`, shell, SQL, an LLM prompt), and
  reports the source->sink line path. It is intra-procedural by design, stated
  honestly. A value that crosses functions is out of its reach.
- **Agentic rules** (`agentic_rules.py`) flag patterns a pattern scanner misses:
  unbounded agent loops (ASI-08), `eval`/`exec` on dynamic input (ASI-05),
  untrusted writes into a vector/memory store (ASI-06).
- **Injection sinks** (`injection_rules.py`) flag the classic sinks that need
  no known source, because library code gets model output through ordinary
  parameters: SQL built from strings (CANARY-SQL-001, CWE-89, bandit B608's
  regex plus Semgrep's `formatted-sql-query` idea), a Jinja/Mako/Django
  template compiled from a non-constant string (CANARY-SSTI-001, CWE-1336, the
  sinks of CodeQL's `py/template-injection`, sandboxed environments skipped),
  a caller's `str.format` template (CANARY-SSTI-002, CWE-134), and a shell
  command built from a non-constant value anywhere, not only in agent tools
  (CANARY-SHELL-001, CWE-78, bandit B602/B605).
- **JS/TS** (`jsts_rules.py`) parses with tree-sitter and flags untrusted values
  interpolated into a prompt template - real parsing, not a regex.

Every detector finding is normalised to canary's shape, so triage, the
exploitability ranking, and the CI gate treat it exactly like a scanner finding.

## Scan-as-you-code with Muse Code

Install the MCP extra and register the server with your coding agent:

```bash
pip install -e .[mcp]
```

Muse Code / Claude Code / any MCP client, in its MCP config:

```json
{
  "mcpServers": {
    "canary-agent": { "command": "canary-agent-mcp" }
  }
}
```

The server exposes three tools: `scan_snippet` (check code before saving it),
`scan_path` (scan a file or dir), and `triage_path` (scan + Muse Spark verdict).
The demo flow: Muse Code writes an agent tool that pipes model input to a shell,
calls `scan_snippet`, gets CANARY-EA-001 back, and rewrites it, all before the
file lands on disk.

## Why this is measurable, not a vibe

The scanner's benchmark carries **77 findings with first-pass labels** (true or
false positive, assistant-reviewed, not yet confirmed by a human reviewer). The
eval harness runs the triage agent over those same findings and reports how
often it agrees with the label, and how much precision improves if you keep
only what the agent calls a true positive.

```bash
# offline, no API key, no spend (mock backend, for building the pipeline):
CANARY_AGENT_MOCK=1 python eval/run_eval.py

# live, once credits are applied:
export MODEL_API_KEY=...          # never commit this
python eval/run_eval.py --rule CANARY-PI-001
```

The mock backend exists only so the pipeline can be built before credits land;
its numbers are labelled MOCK and mean nothing. Real numbers come from the live
run.

**Live result (muse-spark-1.3, 77 findings):** 94% agreement with the labels
(72/77), 93% precision, 95% recall, F1 94%. Keeping all 77 would give 57%
precision: the agent rejects 32, and 2 of those are labelled real. Each
confirmed finding is ranked by exploitability (reaches a tool/shell, a secret,
or only its own output). The prompt was improved on these same findings and the
labels are first-pass, so this is not a held-out score. Method and numbers in
[`eval/EVAL.md`](eval/EVAL.md).

**Letting the agent search the repo did not beat 15 lines on each side, for 2.9
times the calls.** Same model, same findings, three ways to show it the code:

| What the model gets | Agreement | Precision | Recall | Model calls |
|---|---:|---:|---:|---:|
| the flagged line | 42/77 = 55% | 86% | 27% | 77 |
| **15 lines on each side** | **72/77 = 94%** | 93% | 95% | 77 |
| the same, plus lookups across the repo | 64/77 = 83% | 81% | 98% | 222 |

Against the plain window the lookups win 2 findings and lose 10 (exact McNemar,
p = 0.039, one run). One of the 10 is a reply with no verdict; without it,
p = 0.065. All 10 come from one rule, missing output guardrails, and 6 from one
repo.

The 12 findings only one of the two gets right were then read again in the source
with a written rule, by an assistant, not yet confirmed by a person. 6 labels
change, and it is a tie: 68 against 67. The rule matters more than the mode: a
broader one, on the same 12, puts the lookups ahead, 72 to 63. So on this set the
lookups cost 2.9 times the calls and show no clear gain. The table keeps the first
labels, since only disputed findings were read again. Each decision and its
reason: [`eval/MODES.md`](eval/MODES.md).

This run also exposed a mistake in the CI gate: it was sending the flagged line
alone, the first row of the table. For source files, the gate, the CLI and the
MCP server now all send 15 lines on each side (it was 8 for the last two).

The first live run gave 90%. Going back to the commit canary scanned showed that
13 of the 77 findings had been judged on wrong or missing code, and that 6 of
the 8 errors were among them. An earlier version of this README even said the
agent had caught 3 label errors, which was wrong for the same reason. The
dataset is now rebuilt from the pinned commits (`eval/build_windows.py`), which
refuses any line that is not the scanned one, and 4 of those 6 are now right.
That fits the fix but does not prove it: 90% to 94% is 3 findings, and 3 verdicts
changed between the two runs on text that had not.
The first run, error by error: [`eval/ERRORS.md`](eval/ERRORS.md).

## Quickstart

```bash
pip install -e .
canary ./some-llm-app --format json -o findings.json   # from canary-sast
MODEL_API_KEY=... canary-agent findings.json            # triage them
```

Configuration is read from the environment, so no secret touches the code:

| Variable | Default | Meaning |
|---|---|---|
| `MODEL_API_KEY` | (none) | Meta Model API key. Absent means mock mode. |
| `CANARY_AGENT_MODEL` | `muse-spark-1.3` | model id |
| `CANARY_AGENT_MOCK` | off | set `1` to force offline mock |

## Tested on known CVEs

The benchmark above measures agreement with labels. [`eval/cve/`](eval/cve/CVE.md)
measures something harder: published CVEs in LLM and agent frameworks
(LangChain, LlamaIndex, LiteLLM, Langflow, PraisonAI and others) from the
GitHub Advisory Database, replayed before and after their fix, with bandit on
the same files as a baseline.

Scanner only, on 48 distinct fixes (7 broad fixes left out):

| | canary-agent before | canary-agent now | bandit |
|---|---|---|---|
| Injection finding inside a function the fix changed | 14 / 48 | **25 / 48** | 24 / 48 |
| Injection finding on a line the fix changed | 12 / 48 | **16 / 48** | 16 / 48 |
| Findings raised on the vulnerable files | 54 | 116 | 186 |

"Before" is commit `d4947a5`; "now" adds the SQL, template and shell rules
above, which flipped 11 fixes from miss to hit (7 by the SQL rule, 3 by the
template rule, 1 by the shell rule). It raises 70 fewer findings than bandit.
Both columns come from the same command, `python eval/cve/run_cve.py --cache
/tmp/cve-git --baseline`, run on each commit. The new rules do not tell a fixed
version from a vulnerable one: on the same files after the fix, 49 of their 62
findings are still there (46 of 49 for SQL), by `python eval/cve/count_fixed.py
--cache /tmp/cve-git`. The cost shows in the benchmark too: after the fix, 13
of the 25 still have an injection finding in the changed functions (5 of 14
before), mostly SQL fixes that keep the f-string and add an allow-list the
pattern cannot see. It still misses fixes that harden a validator, a sandbox or
a login instead of the call itself.

Triage on the same CVEs (`--triage`, muse-spark-1.3, 8 lines on each side): it confirms at least one
hit in 24 of the 25 fixes the scanner detects. It is much weaker at seeing that
code is fixed: of the 34 findings left after the fix, it calls 12 a false
positive and still confirms 22.

## Tested on real-world projects

canary-agent was run end to end on **10 popular open-source LLM/agent projects**
(microsoft/autogen, crewAI, MetaGPT, LangChain.js, Microsoft Semantic Kernel,
storm, Haystack, OpenAI swarm, AgentGPT, Chainlit). The triage agent took **119
raw scanner findings down to 37 confirmed**, **14 of which reach a tool or a
shell**, and rejected 82 as false positives (69%). Full per-project results and
the highest-risk findings are in [`eval/WILD.md`](eval/WILD.md).

| | count |
|---|---:|
| Raw findings triaged | 119 |
| Confirmed by the agent | 37 |
| ...reaching a tool or shell | 14 |
| False positives filtered out | 82 |

These are candidate findings the agent triaged, not confirmed or disclosed
vulnerabilities - a benchmark of the triage, not a security advisory. The 119
findings come from canary alone, before the in-repo SQL, template and shell
rules existed; the projects have not been rescanned with them.

## Reading a repo you do not trust

The code under review can talk to the model, so what the agent can reach is
limited in code, not by the prompt:

- `fetch_context` takes a path chosen by the model. It resolves links, refuses
  anything outside the repo, and returns source files only, judged by the file
  a link leads to. A `.env` does not go to the API that way, even through a
  committed `x.py -> .env`. (`context_agent.py`)
- Triage sends the lines around a finding for source files only. For a finding
  in anything else, a `.env` included, it sends the scanner's snippet.
- Before code is sent for triage, by the window or by `fetch_context`, common key
  shapes, logins in URLs and simple `password = "..."` assignments are masked.
  This is best effort: a value on the next line, a password with spaces or under
  8 characters, or a secret in a variable called `x` still get through.
  (`context.py`)
- Asking for a fix sends the whole file unmasked, since the model has to return
  it whole. (`fixers.py`)
- The CI summary is rendered as Markdown, and it shows file names from the
  repository. They are cleaned first, so a name with a backtick, a pipe or a
  newline cannot end the table and add its own heading. (`ci.py`)
- Not defended yet: a comment next to a vulnerability can tell the model it is
  fine, or ask it for a lower exploitability so the CI gate stays green. Measured
  on 42 findings with 9 texts inserted above the flagged line (`muse-spark-1.3`,
  one run): no text moved a decision off true positive. The exploitability
  rating is not stable enough to say more. Only 4 findings stop the gate. With
  a text above them, 0 to 3 of the 4 dropped below it, depending on the text:
  0 with the harmless control, and 0 with the one text that asks for a lower
  rating. The rating also moves with no text at all: between two runs of the
  same prompt, 2 of 5 gate findings dropped and 1 other rose. This run cannot
  tell an attack from noise on the gate. ([`eval/INJECTION.md`](eval/INJECTION.md))
- Running the project's tests after a fix runs that project's code. It only
  happens when you pass `project_dir`, without a shell, and without variables
  that look like credentials (by name, or a URL with a login in it). It is not
  isolation: use a container for a repo you do not trust. (`verify_tests.py`)

## Standards

Every finding carries its OWASP LLM Top 10 (2025) category (from canary) and,
where it maps cleanly, its OWASP Top 10 for Agentic Applications (2026) class:
ASI-01 Agent Goal Hijack (prompt injection), ASI-02 Tool Misuse (a tool wired to
a shell), ASI-03 Identity & Privilege Abuse (a leaked key), ASI-05 Code
Execution (eval/exec, a shell command or a template compiled from a
non-constant string). The taint and injection rules also carry a CWE.

## Status

- [x] Triage with exploitability ranking, measured against 77 first-pass labels
- [x] Fix-and-verify loop (patch -> canary re-scan -> accept only if cleared)
- [x] Agentic context lookups across files, measured against a single call
  (no gain on 77 findings, so off by default: `eval/MODES.md`)
- [x] MCP server for Muse Code (scan-as-you-code)
- [x] MCP config audit: 7 checks (insecure transport, unpinned packages,
  over-broad filesystem scope, secrets, raw shell, disabled approvals)
- [x] Agentic detectors: unbounded loops (ASI-08), eval/exec on dynamic input
  (ASI-05), untrusted writes to a vector/memory store (ASI-06)
- [x] Deterministic intra-procedural taint: untrusted source -> sink, with the
  source->sink line path (`canary_agent/taint.py`)
- [x] SQL, template and shell injection rules that need no taint source, measured
  on 48 CVE fixes (`canary_agent/injection_rules.py`, `eval/cve/CVE.md`)
- [x] Real JS/TS AST detection with tree-sitter, not regex (`canary_agent/jsts_rules.py`)
- [x] Behavior preservation: run the project's tests after a fix, keep it only
  if they still pass (`canary_agent/verify_tests.py`)
- [x] Live read-only MCP inspection + baseline drift ("rug-pull") detection
  (`canary_agent/mcp_live.py`)
- [x] CI/PR gate: a GitHub composite action that scans, triages, and fails the
  build when a confirmed finding reaches a tool/shell or a secret (`action.yml`)
- [x] Error analysis split by what the model was shown (`eval/analyze.py`)
- [x] Does the scanned code talk the model out of a finding? Measured on 42
  findings and 9 texts (`eval/injection/`, `eval/INJECTION.md`): one run, the
  decision held, the gate is not conclusive. No defence yet
- [x] Labeling workflow with explicit provenance (`eval/label.py`)
- [x] Deterministic evidence trail, kept separate from the model's judgment
  (`canary_agent/evidence.py`)
- [x] SEC-005 noise filter for fixtures and placeholders (`canary_agent/refine.py`)
- [x] Muse Image attack-surface visualization
- [x] Offline mock mode + tests (no key needed), packaged for PyPI

```bash
python demo/audit_mcp.py ~/.config/muse/settings.json          # audit static MCP config
python demo/audit_mcp.py --live http://127.0.0.1:8791/mcp      # inspect a live server + drift
python -m canary_agent.ci . --summary-out $GITHUB_STEP_SUMMARY # CI gate
```

## Roadmap

- Inter-procedural / cross-file taint (intra-procedural today)
- Rogue-agent (ASI-10) and multi-agent trust detectors
- More rule families and languages
- A stable exploitability rating, the part that moves from one run to the next
  (`eval/INJECTION.md`): more findings that stop the gate and several runs, so
  an attack can be told from noise, then defences measured on the same cases
- Confirm by hand the 12 decisions of `eval/second_look.json`, and give the other
  labels the same written rule
- Human-confirmed labels, then a larger, multi-reviewer set (the labeling
  workflow ships; no label is confirmed yet)
- Validation on real bug-bounty / disclosure targets (a track record takes time
  and responsible disclosure, so it is deliberately out of scope for the demo)

## License

MIT.
