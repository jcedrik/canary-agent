"""Build the code window a triage needs: a few lines around the finding, read
from the real file when it is on disk, otherwise just the snippet the scanner
captured. Keeping the window small is deliberate: it keeps token spend low
(only the finding plus a handful of lines travels to the model). Its size is
the one that was measured: see eval/MODES.md."""

from __future__ import annotations

import os
import re
from typing import Dict, Any

# What may be sent to the model as code. A .env or a config file is not: the
# scanner's snippet masks the key it found, a window around it would not.
CODE_EXT = (".py", ".js", ".ts", ".tsx", ".jsx")


RADIUS = 15   # lines on each side

# Credentials that must not leave the machine with the code around a finding.
_KEY = re.compile(
    r"(?<![A-Za-z0-9_\-])(?:"
    r"sk-[A-Za-z0-9_\-]{20,}"                     # OpenAI, Anthropic and others
    r"|AIza[0-9A-Za-z_\-]{35}"                    # Google
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"                 # AWS
    r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|xox[a-z]-[A-Za-z0-9\-]{10,}"               # Slack
    r"|hf_[A-Za-z0-9]{30,}"                       # Hugging Face
    r"|LLM_\d+_[A-Za-z0-9_\-]{10,}"               # Meta Model API
    r")")
# A quoted value given to a name that says it is a secret, as in db_password =
# "...", "api_key": "..." or token: str = "...". A value with braces is a
# template, not a secret. The repeats are bounded, so hostile text cannot make
# the search slow.
_ASSIGNED = re.compile(
    r"((?:api_?key|access_?key|private_?key|secret|token|passw(?:or)?d|passphrase|credential)\w{0,40}"
    r"[\"']?\]?\s{0,20}(?::\s{0,20}[\w.\[\]]{1,60}\s{0,20}=|[:=])\s{0,20}[rbu]?)([\"'])([^\"'{}\s]{8,})\2", re.IGNORECASE)


def _mask(secret: str) -> str:
    if len(secret) < 16:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]


def mask_secrets(text: str) -> str:
    """Hide credential-shaped values. It works on shapes and names, so a
    password in a variable called x still gets through."""
    text = _KEY.sub(lambda m: _mask(m.group(0)), text)
    return _ASSIGNED.sub(lambda m: m.group(1) + m.group(2) + _mask(m.group(3)) + m.group(2), text)


def code_window(finding: Dict[str, Any], radius: int = RADIUS) -> str:
    """Return up to `radius` lines on each side of the finding's line.

    Falls back to the stored snippet when the file is not available (e.g. the
    offline eval, where the scanned repos are no longer on disk), is a link, or
    is not source code. Secrets are masked either way."""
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
            return mask_secrets("\n".join(out))
        except OSError:
            pass
    return mask_secrets(finding.get("snippet", "") or "")
