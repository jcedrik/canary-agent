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
  (EA-001) and the shell/SQL/exec taint rules; for bandit exec, eval, shell
  and process calls, SQL strings and template environments).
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
recorded in `RESULTS.md`), on the 48 headline fixes. Every number below is in
[`RESULTS.md`](RESULTS.md), which `run_cve.py` generates, with the full
per-fix table. The triage model has not been run on these CVEs yet.

| | canary-agent | bandit |
|---|---|---|
| Hit inside a function the fix changed | 14 / 48 | 24 / 48 |
| Hit on a line the fix changed | 12 / 48 | 16 / 48 |
| Function hit by this tool only | 1 / 48 | 11 / 48 |
| Findings raised on the vulnerable files (all rules) | 54 | 186 |

On these CVEs, canary-agent's deterministic layer is weaker than bandit. The
one fix it hits and bandit does not (AG2, CVE-2026-113663) is a method that
happens to be named `exec`, so it counts by the rule above but is a name match,
not an understanding of the shell command. It raises fewer findings in total
(54 vs 186).

What it catches: `eval`/`exec`/`compile` called on a non-constant argument.
The rule does not track where the value comes from, and it matches any method
named `exec` or `compile`. CANARY-ASI5-001 raises all 23 findings behind the 14
function hits. After the fix, 8 of those 14 fixes have no injection finding
left in the changed functions, 1 deleted them, and 5 still have one.

What it misses, by kind (each fix under the first matching class: SQL,
template, command, code execution):

| Kind | Fixes | canary-agent misses | bandit hits among those |
|---|---|---|---|
| SQL injection (CWE-89) | 12 | 12 | 7 |
| Template injection (CWE-1336) | 5 | 5 | 3 |
| Command injection (CWE-77/78) | 8 | 6 | 1 |
| Code execution (CWE-94/95) | 23 | 11 | 0 |

- **SQL**: canary-agent has no pattern rule for SQL built from strings like
  bandit's B608. Its taint rule CANARY-TAINT-SQL needs a known source
  (`input()`, `request.*`, tool parameters), and library code receives model
  output through ordinary parameters.
- **Templates**: no rule for rendering a non-constant template. bandit's B701
  (autoescape off, an XSS rule) fires in 3 of the 5, on the `Environment(...)`
  line the fixes replaced with a sandboxed environment.
- **Shell calls outside agent tools**: `os.system` on a joined string in a CLI
  (LlamaIndex CVE-2025-1753), which bandit's B605 flags. EA-001 only looks
  inside agent tool functions, and the shell taint rule needs a known source.
- **Command and code execution** (17 misses, bandit catches 1): in 4 of them
  the fix changed a validator or a sandbox, not the line that runs the code
  (LlamaIndex `DunderVisitor`, smolagents `safer_eval`, Langroid
  `CommandValidator`, Langflow MCP `validate_command`), and in 2 the advisory
  is about unauthenticated access (Langflow CVE-2025-3248 and CVE-2026-33017).
  A rule on the `eval` or `subprocess` line cannot point at a weak check or a
  missing login in another function. The other 10 are not classified here;
  their changed functions are listed in `RESULTS.md`.

These misses are the work list: an SQL-from-strings rule, a template rule, a
shell rule outside agent tools, and
reasoning about checks rather than sinks (where the triage model, given more
context, has to do better than a pattern).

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
