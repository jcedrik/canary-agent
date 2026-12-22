"""Build the code window a triage needs: a few lines around the finding, read
from the real file when it is on disk, otherwise just the snippet the scanner
captured. Keeping the window small is deliberate: it keeps token spend low
(only the finding plus a handful of lines travels to the model). Its size is
the one that was measured: see eval/MODES.md."""

from __future__ import annotations

import os
from typing import Dict, Any

# What may be sent to the model as code. A .env or a config file is not: the
# scanner's snippet masks the key it found, a window around it would not.
CODE_EXT = (".py", ".js", ".ts", ".tsx", ".jsx")


RADIUS = 15   # lines on each side


def code_window(finding: Dict[str, Any], radius: int = RADIUS) -> str:
    """Return up to `radius` lines on each side of the finding's line.

    Falls back to the stored snippet when the file is not available (e.g. the
    offline eval, where the scanned repos are no longer on disk), is a link, or
    is not source code."""
    path = finding.get("file", "")
    line = int(finding.get("line", 0) or 0)
    # A repo can commit a link to a file outside it, so links are not followed.
    if (path and line and path.endswith(CODE_EXT)
            and os.path.isfile(path) and not os.path.islink(path)):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            lo = max(0, line - 1 - radius)
            hi = min(len(lines), line + radius)
            out = []
            for i in range(lo, hi):
                marker = ">>" if (i + 1) == line else "  "
                out.append(f"{marker} {i + 1:>5} | {lines[i].rstrip()}")
            return "\n".join(out)
        except OSError:
            pass
    return finding.get("snippet", "")
