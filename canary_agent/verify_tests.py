"""Behavior-preservation check.

A fix that clears the scanner by deleting the feature is not a fix. After a
patch is verified by re-scan, this runs the project's own test command and
reports whether it still passes, so a behavior-breaking "fix" is caught.

The project under test is someone else's code. Running its tests runs that
code, so this only happens when the caller asks for it. No shell parses the
command, and variables that look like credentials are left out of the child's
environment, so a test that prints or uploads its environment does not give
them away. This is not isolation: the tests run as you, and on Linux they can
still read this process through /proc. Use a container for a repo you do not
trust.
"""

from __future__ import annotations

import glob
import os
import re
import shlex
import shutil
import subprocess
from typing import Dict, Any, List, Optional, Sequence, Union

_SECRET_WORDS = {"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD", "PASSPHRASE",
                 "CREDENTIAL", "COOKIE", "AUTH", "PAT", "JWT"}
_SECRET_ENDINGS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD")
_URL_WITH_LOGIN = re.compile(r"://[^/\s@]+@")


def looks_secret(name: str, value: str = "") -> bool:
    """MODEL_API_KEY, GITHUB_TOKEN2, API_KEYS, DB_PASS, pgpassword, or any
    variable whose value is a URL with a login in it (DATABASE_URL)."""
    if name.upper() == "PWD":  # the working directory, not a password
        return False
    for word in re.split(r"[^A-Za-z]+", name.upper()):
        for w in (word, word[:-1] if word.endswith("S") else word):
            if w in _SECRET_WORDS or w.endswith(_SECRET_ENDINGS):
                return True
    return bool(_URL_WITH_LOGIN.search(value))


def clean_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The environment without the variables that look like credentials."""
    env = dict(os.environ if env is None else env)
    return {k: v for k, v in env.items() if not looks_secret(k, v)}


def split_cmd(cmd: Union[str, Sequence[str]]) -> List[str]:
    """Turn a command into an argument list, with no shell.

    Whatever a shell would have interpreted is refused rather than passed on
    as a literal: `pytest tests/test_*.py` without a shell looks for a file
    called test_*.py and reads as a failed fix."""
    if not isinstance(cmd, str):
        return list(cmd)
    quote, word, skip = "", "", False
    for ch in cmd + " ":
        if skip:  # the character after a backslash is literal
            skip, word = False, word + "x"
        elif ch == "\\" and quote != "'" and os.name != "nt":
            skip = True
        elif quote:
            if ch == quote:
                quote = ""
            elif quote == '"' and ch in "$`":
                raise ValueError(_refusal(cmd))
        elif ch in "'\"":
            quote, word = ch, word + "x"
        elif ch in "|&;<>()$`*?{\n" or (not word and ch in "~#"):
            raise ValueError(_refusal(cmd))
        elif ch.isspace():
            if "[" in word and "::" not in word:  # a glob, unless it is a pytest id
                raise ValueError(_refusal(cmd))
            word = ""
        else:
            word += ch
    # Backslashes are path separators on Windows, escapes elsewhere.
    args = shlex.split(cmd, posix=os.name != "nt")
    if os.name == "nt":
        args = [a[1:-1] if len(a) > 1 and a[0] == a[-1] and a[0] in "'\"" else a for a in args]
    if not args:
        raise ValueError("empty test command")
    return args


def _refusal(cmd: str) -> str:
    return (f"test command needs a shell ({cmd!r}); put it in a script or a "
            "Makefile target, or quote the special character")


def find_program(name: str, project_dir: str) -> Optional[str]:
    """`pytest` is looked up on PATH; `./gradlew` or `.venv/bin/pytest` is a
    path inside the project, wherever this process was started."""
    if os.path.dirname(name):
        path = name if os.path.isabs(name) else os.path.join(os.path.abspath(project_dir), name)
        return shutil.which(path)
    return shutil.which(name)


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
    env = clean_env()
    while len(args) > 1 and re.match(r"[A-Za-z_]\w*=", args[0]):  # PYTHONPATH=. pytest
        name, value = args.pop(0).split("=", 1)
        env[name] = value
    exe = find_program(args[0], project_dir)
    if exe is None:
        return {"ran": False, "passed": None, "cmd": cmd, "note": f"{args[0]} not found"}
    try:
        p = subprocess.run([exe, *args[1:]], cwd=project_dir, capture_output=True,
                           text=True, errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"ran": True, "passed": False, "cmd": cmd, "note": "tests timed out"}
    except OSError as e:  # a script without a shebang, for one
        return {"ran": False, "passed": None, "cmd": cmd, "note": f"could not start {args[0]}: {e.strerror}"}
    tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
    hidden = sorted(k for k in os.environ if k not in env)
    if p.returncode and hidden:  # a test that needs one of these fails for that reason, not the fix
        tail.append("not passed to the tests: " + ", ".join(hidden))
    return {"ran": True, "passed": p.returncode == 0, "cmd": cmd,
            "note": "\n".join(tail)}
