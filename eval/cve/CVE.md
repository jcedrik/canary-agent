# Benchmark on known CVEs

The 77-finding eval (`eval/EVAL.md`) asks "does the agent agree with a label
about findings the scanner raised?". It cannot tell whether the scanner finds
the vulnerabilities that actually got exploited and fixed. This benchmark does:
it replays published CVEs in LLM and agent frameworks, before and after their
fix, and checks what canary-agent says on each side, with bandit on the same
files as a baseline.

## Selection

`build_dataset.py` reads a snapshot of the
[GitHub Advisory Database](https://github.com/github/advisory-database).

The list of packages is written by hand: names starting with `langchain`,
`langgraph`, `llama-index`, `praisonai` or `composio`, plus a list of
application and agent frameworks (LiteLLM, Langflow, Langroid, Haystack,
MetaGPT, AG2, Agno, smolagents, mem0, PandasAI, DB-GPT, Open WebUI, OpenHands
and others; see `FRAMEWORKS` in the script). General ML and serving
infrastructure (MLflow, vLLM, Gradio, Transformers) is left out on purpose:
their advisories are about model files and servers, not code that calls a
model.

The rest is a fixed rule, applied as is, without looking at the results. An
advisory is kept when:

1. it is GitHub-reviewed, not withdrawn and not a duplicate, and affects one
   of those PyPI packages;
2. it carries a code, command, SQL or template injection CWE (94, 95, 77, 78,
   89, 1336): the sink classes canary-agent is built for;
3. it links a fix commit (a commit URL, or a commit inside a pull request)
   that changes a Python file outside tests, docs and examples. When an advisory links
   several commits, the **first** one that qualifies is used (14 advisories
   link more than one).

Snapshot used for the committed `dataset.json`: advisory-database commit
`37d13c1c` (2026-12-18). 132 advisories match rules 1 and 2. 62 also have a
usable fix commit; of the other 70, 58 link no commit, 8 link only a pull
request, 2 link a commit the repository's git server does not serve, and 2
link a commit that
changes no non-test Python code. The 62 advisories share 55 distinct fix
commits.

## Method

The fix commit's first parent is the vulnerable version (2 of the fixes are
merge commits). The **changed functions** are the functions of the parent that
contain a line the fix removed or changed; an insertion counts only when it
lands inside a function. Blank-line-only changes are ignored. Renames are not followed, so a file the fix moved
counts as deleted and its old content is still scanned.

`run_cve.py` writes only the files the fix changed, before and after the fix,
into a scratch directory, and scans each side with `rescan.scan_all` (canary
plus the in-repo detectors, the same scan the CI gate uses).

- A **hit** is a finding of an injection rule (`RELEVANT_RULES`: for
  canary-agent the eval/exec/compile rule, shell calls inside agent tools
  (EA-001), the shell/SQL/exec taint rules, and the SQL, template and shell
  rules of `injection_rules.py`; for bandit exec, eval, shell and process
  calls, SQL strings and template environments).
  A finding of another rule (a bare `except`, an `assert`) is not a hit; the
  any-rule count is reported separately as a looser number.
- **Function hit**: a hit inside a changed function. This is a loose match: a
  fix can change a neighbouring function.
- **Line hit**: a hit on a line the fix removed or changed. This is the strict
  match.
- **After the fix**, the same functions are looked up by name: "removed" when
  the fix deleted every function that held a hit, otherwise "flag left" or "no
  flag left" depending on whether an injection finding is still inside them.

A fix often keeps the dangerous call and adds a check around it (a sandbox, a
blocklist), so "flag left" is not automatically a false positive. Telling
those apart is the triage model's job: with `--triage`, every hit should be
called a true positive and every finding left after the fix a false positive.

Advisories that share a fix commit count once. Fixes that touch more than 5
files or 20 functions ("broad", usually a refactor or a merge) are listed but
kept out of the headline numbers, because a finding somewhere in 100 functions
says little.

## Results (scanner only, no model)

canary-sast 0.2.1 with this repository's detectors and bandit 1.8.6 (versions
recorded in `RESULTS.md`), on the 48 headline fixes. Every number in the
"now" column is in [`RESULTS.md`](RESULTS.md), which `run_cve.py` generates,
with the full per-fix table. The "before" column is the same command run on
commit `d4947a5`, before the rules of `injection_rules.py` existed. The triage
model is measured separately, below.

| | canary-agent before | canary-agent now | bandit |
|---|---|---|---|
| Hit inside a function the fix changed | 14 / 48 | 25 / 48 | 24 / 48 |
| Hit on a line the fix changed | 12 / 48 | 16 / 48 | 16 / 48 |
| Findings raised on the vulnerable files (all rules) | 54 | 116 | 186 |
| Fixes hit by canary-agent, not by bandit | 1 / 48 | 2 / 48 | |
| Fixes hit by bandit, not by canary-agent | 11 / 48 | 1 / 48 | |

```bash
python eval/cve/run_cve.py --cache /tmp/cve-git --baseline   # "now" and bandit
git checkout d4947a5 && python eval/cve/run_cve.py --cache /tmp/cve-git --baseline   # "before"
```

canary-agent now hits one more fix than bandit inside the changed functions
(25 vs 24, one of the 25 being the AG2 name match below), the same number on
the changed lines (16 vs 16), and raises 70 fewer findings (116 vs 186). But
the new rules do not tell a fixed version from a vulnerable one: on the same
files after the fix, 49 of their 62 findings are still there (46 of 49 for
CANARY-SQL-001), and 8 of the 11 fixes they hit are still flagged inside the
changed functions (`python eval/cve/count_fixed.py --cache /tmp/cve-git`).
The "before" run reproduces the `RESULTS.md` committed at `d4947a5` byte for
byte.

The two fixes canary-agent hits and bandit does not: AG2 CVE-2026-113663, a
method that happens to be named `exec` (a name match, not an understanding of
the shell command), and LangChain CVE-2023-36281, where
`jinja2.Template(template)` compiles a caller's template. The one fix bandit
hits and canary-agent does not is LangChain CVE-2025-65106 (B701 on an
`Environment()` that only parses the template).

What it catches:

- `eval`/`exec`/`compile` called on a non-constant argument
  (CANARY-ASI5-001, 23 findings behind 14 function hits). The rule does not
  track where the value comes from, and it matches any method named `exec` or
  `compile`.
- SQL text built with `+`, `%`, `.format()` or an f-string from a non-constant
  value (CANARY-SQL-001, 23 findings behind 7 function hits). Same keyword
  regex as bandit's B608; like Semgrep's `formatted-sql-query`, a built string
  passed to `execute()` on a receiver named like a database handle (`cur`,
  `conn`, `self._conn`, `session`...) counts even without a SQL keyword.
- A Jinja, Mako or Django template compiled from a non-constant string
  (CANARY-SSTI-001, 10 findings behind 3 function hits), the sinks of CodeQL's
  `py/template-injection`. A name bound only to a `SandboxedEnvironment` in
  its scope is not reported.
- A shell command built from a non-constant value, anywhere
  (CANARY-SHELL-001, 2 findings behind 1 function hit): bandit's B602/B605
  call lists. A command whose every value goes through `shlex.quote` is
  reported Low.

The 11 fixes that flipped from miss to hit: by the SQL rule, LiteLLM
CVE-2024-5225, LlamaIndex CVE-2024-11958 and CVE-2025-1750, LangGraph
CVE-2025-8709 and CVE-2025-67644, Agno CVE-2026-10105 and mem0
CVE-2026-115324; by the template rule, Haystack CVE-2024-41950, spaCy-LLM
CVE-2025-25362 and LangChain CVE-2023-36281 (classed as code execution); by
the shell rule, LlamaIndex CVE-2025-1753.

The cost is a weaker "after the fix" signal. Of the 25 fixes hit, 11 have no
injection finding left in the changed functions, 1 deleted them, and 13 still
have one; before, it was 8, 1 and 5 of 14. The 8 new "flag left" are all SQL,
template or shell findings: most SQL fixes keep the f-string and add an
allow-list or a key check around it (LangGraph `_validate_filter_key`), which
a pattern on the string cannot see. 34 injection findings are left in the
changed functions after the fixes: 20 CANARY-SQL-001, 11 CANARY-ASI5-001, 2
CANARY-SHELL-001, 1 CANARY-SSTI-001 (from `results.json`). Telling a fixed
query from a vulnerable one is the triage model's job.

## Results with the triage model

`muse-spark-1.3`, one run, 8 lines on each side of the finding (the labelled
benchmark uses 15), same 48 fixes:

| | Findings | called true positive | called false positive |
|---|---:|---:|---:|
| Hits before the fix (should be true positives) | 58 | 54 | 4 |
| Findings left after the fix (should be false positives) | 34 | 22 | 12 |

Per fix, it confirms at least one hit in 24 of the 25 detected. The one it
rejects is CVE-2025-25362: it says the template comes from the developer, not
from an attacker. After the fix it still confirms 22 of 34, in 11 of the 13 fixes
that have one left, so it is a poor judge of whether code has been fixed. The
check a fix adds can be in another function, outside the window. Not every one of the 22 has to be an error either,
since a patched function can hold another dangerous call; they were not reviewed
by hand. The model may also know these public CVEs from its training.

## What it misses

What it misses, by kind (each fix under the first matching class: SQL,
template, command, code execution):

| Kind | Fixes | canary-agent misses (before) | canary-agent misses (now) | bandit hits among the misses now |
|---|---|---|---|---|
| SQL injection (CWE-89) | 12 | 12 | 5 | 0 |
| Template injection (CWE-1336) | 5 | 5 | 3 | 1 |
| Command injection (CWE-77/78) | 8 | 6 | 5 | 0 |
| Code execution (CWE-94/95) | 23 | 11 | 10 | 0 |

- **SQL** (5 misses): the injectable SQL is in a function the fix did not
  change (PraisonAI CVE-2026-40315: the fix validates `table_prefix` in
  `__init__`, the f-string queries that use it are flagged in other methods),
  or the fix is not about a SQL string in the changed code (Langroid
  CVE-2026-50180 extends a module-level blocklist of a validator, DB-GPT
  CVE-2024-10901 is an arbitrary file write, LlamaIndex CVE-2024-12911 an
  insecure temporary file, LlamaIndex CVE-2025-1793 changes a prompt
  formatter).
- **Templates** (3 misses): LiteLLM CVE-2026-37004 compiles the template with
  `self.jinja_env.from_string(...)`, which CANARY-SSTI-001 flags, but in a
  method the fix did not change (the fix changed `__init__`, where the
  environment is created). LangChain CVE-2025-65106 and CVE-2026-40087 are
  about attribute access through a sandboxed environment or an f-string
  template validator: there is no unsandboxed compile to point at.
- **Command and code execution** (15 misses, bandit catches none): in 4 of
  them the fix changed a validator or a sandbox, not the line that runs the
  code (LlamaIndex `DunderVisitor`, smolagents `safer_eval`, Langroid
  `CommandValidator`, Langflow MCP `validate_command`), and in 2 the advisory
  is about unauthenticated access (Langflow CVE-2025-3248 and CVE-2026-33017).
  A rule on the `eval` or `subprocess` line cannot point at a weak check or a
  missing login in another function. The other 9 are not classified here;
  their changed functions are listed in `RESULTS.md`.

The rest of the work list is reasoning about checks rather than sinks (where
the triage model, given more context, has to do better than a pattern), and
following a value across functions.

## How to run

```bash
git clone --depth 1 --filter=blob:none --sparse \
    https://github.com/github/advisory-database.git /tmp/adb
git -C /tmp/adb sparse-checkout set advisories/github-reviewed

# rebuild the dataset (a few minutes, blob-less fetches only)
python eval/cve/build_dataset.py --advisories /tmp/adb --cache /tmp/cve-git

# scanner and baseline (no key, no spend)
pip install canary-sast==0.2.1 bandit==1.8.6
python eval/cve/run_cve.py --cache /tmp/cve-git --baseline

# the SQL, template and shell rules' findings before vs after each fix
python eval/cve/count_fixed.py --cache /tmp/cve-git

# with the triage model (uses MODEL_API_KEY; one call per hit and per finding left)
MODEL_API_KEY=... python eval/cve/run_cve.py --cache /tmp/cve-git --baseline --triage
```

A newer advisory snapshot can add advisories and change the numbers; the
committed `dataset.json` pins the set used here. Nothing from the target
projects is executed: the scripts only read git objects and parse source.

## Limits

- Only the files a fix changed are scanned, so cross-file flows are out of
  reach by construction.
- "A function the fix changed" is a proxy for "the vulnerable code"; the line
  hit is the strict one.
- The package list is a judgement call; the per-fix table in `RESULTS.md`
  lets anyone recount with a different list.
- One fix lives in a dependency rather than a framework: CVE-2023-39631 is
  listed under LangChain, but its fix commit is in `pydata/numexpr`.
- Only the first qualifying commit of an advisory is scanned; 14 advisories
  link more than one, and a partial first fix can hide the real change.
- 1 headline fix (Langroid CVE-2026-50180) changes only module-level code (a
  blocklist), so it cannot be a function hit.
- 48 fixes is a small sample.
- These are public, fixed vulnerabilities. The benchmark reports nothing new
  about any project.
