"""Behavior-preservation check.

A fix that clears the scanner by deleting the feature is not a fix. After a
patch is verified by re-scan, this runs the project's own test command and
reports whether it still passes, so a behavior-breaking "fix" is caught.

The project under test is someone else's code. Running its tests runs that
code, so this only happens when the caller asks for it, and two things are
kept out of reach: no shell parses the command, and the child process does not
inherit API keys or tokens from the environment. This is not a sandbox: use a
container for a repo you do not trust.
"""

from __future__ import annotations

import glob
import os
import re
import shlex
import shutil
import subprocess
from typing import Dict, Any, List, Optional, Sequence, Union

_SECRET_NAME = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|COOKIE|AUTH)(_|$)", re.IGNORECASE)


def clean_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The environment without variables whose name looks like a secret
    (MODEL_API_KEY, GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY...)."""
    env = dict(os.environ if env is None else env)
    return {k: v for k, v in env.items() if not _SECRET_NAME.search(k)}


def split_cmd(cmd: Union[str, Sequence[str]]) -> List[str]:
    """Turn a command into an argument list, with no shell. Shell operators
    are refused instead of being passed as odd arguments."""
    if not isinstance(cmd, str):
        return list(cmd)
    lexer = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    args = list(lexer)
    if not args:
        raise ValueError("empty test command")
    bad = [a for a in args if a and set(a) <= set("();<>|&")]
    if bad or "`" in cmd or "$(" in cmd:
        raise ValueError(f"test command uses shell syntax ({cmd!r}); "
                         "put it in a script or a Makefile target")
    return args


def detect_cmd(project_dir: str) -> Optional[str]:
    """Best-effort detection of a project's test command."""
    j = os.path.join
    if any(os.path.exists(j(project_dir, f)) for f in ("pytest.ini", "tox.ini", "conftest.py")) \
            or glob.glob(j(project_dir, "tests", "**", "test_*.py"), recursive=True) \
            or glob.glob(j(project_dir, "test_*.py")):
        return "pytest -q"
    if os.path.exists(j(project_dir, "package.json")):
        return "npm test --silent"
    if os.path.exists(j(project_dir, "Makefile")):
        return "make test"
    return None


def run_tests(project_dir: str, cmd: Union[str, Sequence[str], None] = None,
              timeout: int = 300) -> Dict[str, Any]:
    cmd = cmd or detect_cmd(project_dir)
    if not cmd:
        return {"ran": False, "passed": None, "cmd": None,
                "note": "no test command detected"}
    try:
        args = split_cmd(cmd)
    except ValueError as e:
        return {"ran": False, "passed": None, "cmd": cmd, "note": str(e)}
    exe = shutil.which(args[0])  # finds npm.cmd on Windows, which needs no shell this way
    if exe is None:
        return {"ran": False, "passed": None, "cmd": cmd, "note": f"{args[0]} not found"}
    try:
        p = subprocess.run([exe, *args[1:]], cwd=project_dir, capture_output=True,
                           text=True, errors="replace", timeout=timeout, env=clean_env())
    except subprocess.TimeoutExpired:
        return {"ran": True, "passed": False, "cmd": cmd, "note": "tests timed out"}
    tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
    return {"ran": True, "passed": p.returncode == 0, "cmd": cmd,
            "note": "\n".join(tail)}
