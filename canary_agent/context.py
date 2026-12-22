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
# Repeats are bounded, so hostile text cannot make a search slow.
_KEY = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?:"
    r"sk-[A-Za-z0-9_\-]{20,}"                     # OpenAI, Anthropic and others
    r"|AIza[0-9A-Za-z_\-]{35}"                    # Google
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"                 # AWS
    r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_\-]{20,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"      # Stripe
    r"|xox[a-z]-[A-Za-z0-9\-]{10,}"               # Slack
    r"|hf_[A-Za-z0-9]{30,}"                       # Hugging Face
    r"|LLM_\d+_[A-Za-z0-9_\-]{10,}"               # Meta Model API
    r")")
_BEARER = re.compile(r"(\bBearer\s{1,5})([A-Za-z0-9_\-.=+/]{16,})", re.IGNORECASE)
_URL_LOGIN = re.compile(r"(://[^\s:/@\"']{1,100}:)([^\s/@\"'{}]{1,200})(?=@)")
_PEM = re.compile(r"(-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----).*?(?=-----END|\Z)", re.DOTALL)
# A quoted value given to a name that says it is a secret: db_password = "...",
# "x-api-key": "...", token: str | None = "...", key = os.getenv("KEY", "...").
# A value with braces is a template, not a secret, and token_url is an address.
_ASSIGNED = re.compile(
    r"((?:api[_-]?key|access_?key|private_?key|secret|token(?!iz)|passw(?:or)?d|pwd|passphrase|credential)\w{0,40}"
    r"(?<!_url)(?<!_path)(?<!_file)(?<!_name)(?<!_env)"
    r"[\"']?\]?\s{0,200}(?::\s{0,20}[\w.\[\]| ]{1,60}=|[=!]=|[:=])\s{0,20}"
    r"(?:[\w.]{1,60}\(\s{0,5}[\"'][^\"'\n]{0,80}[\"']\s{0,5}(?:,|\)\s{0,5}(?:or|\|\||\?\?))\s{0,5})?"
    r"[rbu]?)([\"'`])([^\"'`{}\s]{8,})\2", re.IGNORECASE)
# YOUR_API_KEY or OPENAI_API_KEY: the name of a variable, or a placeholder. The
# model needs to see that it is one.
_VARIABLE = re.compile(r"[A-Z]+(?:_[A-Z]+)+")


def _mask(secret: str) -> str:
    if len(secret) < 16:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]


def mask_secrets(text: str) -> str:
    """Hide credential-shaped values, best effort: it knows common key shapes
    and simple assignments. A password in a variable called x gets through."""
    def assigned(m):
        value = m.group(3)
        return m.group(0) if _VARIABLE.fullmatch(value) else m.group(1) + m.group(2) + _mask(value) + m.group(2)

    text = _PEM.sub(lambda m: m.group(1) + " (masked) ", text)
    text = _KEY.sub(lambda m: _mask(m.group(0)), text)
    text = _BEARER.sub(lambda m: m.group(1) + _mask(m.group(2)), text)
    text = _URL_LOGIN.sub(lambda m: m.group(1) + "****", text)
    return _ASSIGNED.sub(assigned, text)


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
