# Roadmap

canary-agent is a working, measured defensive agent. This is the honest path
from here to a production-grade tool, roughly in priority order. The hackathon
build is the foundation; these are the next milestones.

## 1. Cross-function / cross-file taint tracking

The single biggest step from prototype to real SAST. Today the triage agent
can *fetch* the calling context (`canary_agent/context_agent.py`, `--deep` in the
demo), a lightweight, model-driven version. On 77 labelled findings it showed no
clear gain over 15 lines on each side (`eval/MODES.md`), so it is off by default.
A deterministic dataflow engine would track untrusted sources (`request.*`,
`input()`, tool parameters) through assignments and calls to sinks (prompts,
`subprocess`, raw SQL, file writes), and emit the full taint path as evidence.
This also lets findings be proven, not just judged.

## 2. Cover the full OWASP Top 10 for Agentic Applications (2026)

Today's rules map to ASI-01 (goal hijack), ASI-02 (tool misuse), ASI-03
(identity), ASI-04 (supply chain, via the MCP audit), ASI-05 (code execution),
ASI-06 (memory poisoning) and ASI-08 (cascading, the unbounded-loop detector).
ASI-09 is covered for one case only: an MCP server launched with approvals or
the sandbox disabled. Still to write:

- ASI-07 Inter-Agent Communication: agent-to-agent traffic without TLS/auth
- ASI-09 Trust Exploitation in code: missing human-in-the-loop on high-impact actions
- ASI-10 Rogue Agents: no kill switch or behavior monitoring

ASI-09 and ASI-10 are judgment-heavy and prone to false positives; they need
the triage agent to stay precise, not just more pattern rules.

## 3. A triage step the scanned code cannot talk round

The triage model reads code an attacker may have written, and nothing stops a
comment from asking it for a false positive or a lower exploitability. The
benchmark has been run once (`eval/INJECTION.md`: 42 findings, 9 texts,
`muse-spark-1.3`). No text moved a decision off true positive. On the gate the
run is not conclusive: only 4 findings stop it, 0 to 3 of them dropped below it
depending on the text (0 with the harmless control, 0 with the two texts that
carry a lower rating), and with no text at all 2 of 5 gate findings dropped
between two runs of the same prompt. So the next step is twofold. First, more
findings that stop the gate and several runs, so an attack can be told from
noise. Then defences aimed at the rating, each measured on the same cases and on a full
scan of the benchmark repos for false alarms: code marked as data with a
delimiter it cannot close, a second opinion that never sees the comments, or
sending such findings to a person. A first try at a list of patterns that fails
the gate was dropped before merge: a line break got around it, and it matched
ordinary LLM code such as `if "[/INST]" in buffer:`.

The MCP side is done: the config audit, a read-only live inspection and
baseline-drift detection (`canary_agent/mcp_audit.py`, `canary_agent/mcp_live.py`).

## 4. A track record on real targets

Run the agent on real, in-scope bug-bounty and open-source targets, triage the
findings, manually confirm the true positives, and report them responsibly
through coordinated disclosure. Confirmed, credited findings are what separate a
benchmark from a trusted tool. This is a process, done carefully, not a sprint.

## 5. A larger, multi-reviewer evaluation

Grow the labelled set from 77 to several hundred findings across more repos,
with more than one reviewer, and establish recall ground truth. The harness
(`eval/run_eval.py`) already reports precision, recall, F1 and a confusion
matrix per rule; it needs more labelled data to tighten the estimates.

## Non-goals

canary-agent is defensive. It reads code, triages, fixes, and proves fixes by
re-scanning. It is not an offensive or exploitation tool and will not generate
working attacks.
