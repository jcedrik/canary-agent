"""Rebuild labeled_with_context.json from the exact commits canary scanned.

The first dataset (labeled_with_context_v1.json) read each file from whatever
version was at hand. Where the file had changed since the scan, the window
around "line 718" was other code, and the model was graded on code the label
was never about. This builder reads every file at the commit pinned in
snapshots.json (the same list as canary's bench/snapshots.txt) and refuses to
write anything unless every flagged line still holds the scanned snippet.

    python eval/build_windows.py --cache /tmp/eval-git           # rebuild
    python eval/build_windows.py --cache /tmp/eval-git --check   # CI-style check

Needs git and network access to github.com; no model call.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V1 = os.path.join(HERE, "labeled_with_context_v1.json")
OUT = os.path.join(HERE, "labeled_with_context.json")
SNAPSHOTS = os.path.join(HERE, "snapshots.json")
RADIUS = 15
SNIPPET_MAX = 160


def window(lines: list, line: int, radius: int = RADIUS) -> str:
    """The flagged line marked with >>, with `radius` lines on each side."""
    lo, hi = max(0, line - 1 - radius), min(len(lines), line + radius)
    return "\n".join(
        f"{'>>' if i + 1 == line else '  '} {i + 1:>5} | {lines[i].rstrip()}"
        for i in range(lo, hi))


def line_matches(snippet: str, source_line: str) -> bool:
    """Does the source line hold the scanned snippet? canary masks the middle
    of secrets with asterisks, so a masked run matches any text, and cuts long
    lines at 160 characters. Otherwise the whole line has to be the same."""
    first = next((s.strip() for s in snippet.splitlines() if s.strip()), "")
    if not first:
        return False
    parts = [re.escape(p) for p in re.split(r"\*{3,}", first)]
    rest = ".*" if len(snippet) >= SNIPPET_MAX else ""
    return re.fullmatch(".+".join(parts) + rest, source_line.strip()) is not None


def checkout(repo: str, commit: str, cache: str, full: bool = False) -> str:
    """Fetch one commit of a repo into the cache. Blobs come on demand unless
    `full`, which checks out the tree (the lookup mode searches files)."""
    path = os.path.join(cache, repo.replace("/", "__"))
    if not os.path.isdir(os.path.join(path, ".git")):
        os.makedirs(path, exist_ok=True)
        _git(path, "init", "-q")
        _git(path, "remote", "add", "origin", f"https://github.com/{repo}")
    if subprocess.run(["git", "-C", path, "cat-file", "-e", commit],
                      capture_output=True).returncode:
        _git(path, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)
    if full:
        # The lookup mode reads whatever is on disk: only the commit may be there.
        extra = _git(path, "ls-files", "--others").splitlines()
        if extra:
            raise RuntimeError(f"{path} holds files that are not in the commit ({extra[0]}, ...); "
                               "use an empty --cache directory")
        _git(path, "-c", "core.symlinks=false", "checkout", "-q", "--force", commit)
    return path


def _git(path: str, *args: str) -> str:
    p = subprocess.run(["git", "-C", path, *args], capture_output=True)
    if p.returncode:
        raise RuntimeError(f"git {args[0]} failed in {path}: {p.stderr.decode()[-300:]}")
    return p.stdout.decode("utf-8", errors="replace")


def build(cache: str) -> list:
    rows, bad = [], []
    commits = json.load(open(SNAPSHOTS, encoding="utf-8"))
    for r in json.load(open(V1, encoding="utf-8")):
        path = checkout(r["repo"], commits[r["repo"]], cache)
        lines = _git(path, "show", f"{commits[r['repo']]}:{r['file']}").splitlines()
        n = r["line"]
        if n > len(lines) or not line_matches(r["snippet"], lines[n - 1]):
            bad.append(f"{r['repo']} {r['file']}:{n}")
            continue
        rows.append({**r, "code_context": window(lines, n), "commit": commits[r["repo"]]})
    if bad:
        raise SystemExit("flagged line does not hold the scanned snippet:\n  " + "\n  ".join(bad))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache", required=True, help="directory for the pinned checkouts")
    ap.add_argument("--check", action="store_true", help="compare instead of writing")
    args = ap.parse_args()
    text = json.dumps(build(args.cache), indent=2, ensure_ascii=False) + "\n"
    if args.check:
        same = open(OUT, encoding="utf-8").read() == text
        print("dataset is up to date" if same else "dataset differs from the pinned source")
        return 0 if same else 1
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
