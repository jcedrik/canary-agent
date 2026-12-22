"""What a hostile repo can make the agent read or run."""

import json
import os
import sys
import time
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary_agent.context_agent import _resolve, triage_with_lookups
from canary_agent.config import Config
from canary_agent.context import code_window, mask_secrets
from canary_agent.model_client import ModelClient
from canary_agent.schema import Finding
from canary_agent.verify_tests import looks_secret, run_tests, split_cmd


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "app.py").write_text("def handler():\n    pass\n")
    (r / ".env").write_text("API_KEY=abc\n")
    private = tmp_path / "repo-private"
    private.mkdir()
    (private / "keys.py").write_text("PRIVATE_KEY = 1\n")
    return r


def read(repo, path):
    return _resolve(str(repo), {"kind": "file", "path": path})


def test_reads_a_source_file_in_the_repo(repo):
    assert "def handler" in read(repo, "app.py")
    assert "def handler" in read(repo, "/app.py")


@pytest.mark.parametrize("path", [
    "../repo-private/keys.py",       # shares the root as a string prefix
    "../../../../../../etc/passwd",
    "sub/../../repo-private/keys.py",
    "app.py\0",
])
def test_refuses_paths_outside_the_repo(repo, path):
    assert read(repo, path) == "(path outside the repository)"


def test_does_not_send_env_files_to_the_model(repo):
    assert read(repo, ".env") == "(only source files can be read)"


def test_symlinks_do_not_lead_out(repo):
    try:
        (repo / "link.py").symlink_to(repo.parent / "repo-private" / "keys.py")
    except OSError:
        pytest.skip("no symlinks here")
    assert read(repo, "link.py") == "(path outside the repository)"
    assert "PRIVATE_KEY" not in _resolve(str(repo), {"kind": "definition", "symbol": "PRIVATE_KEY"})


def test_a_link_to_env_does_not_leak_through_a_search(repo):
    try:
        (repo / "settings_link.py").symlink_to(repo / ".env")
    except OSError:
        pytest.skip("no symlinks here")
    assert "abc" not in _resolve(str(repo), {"kind": "definition", "symbol": "API_KEY"})
    assert read(repo, "settings_link.py") == "(only source files can be read)"


def test_a_link_inside_the_repo_is_still_searched(repo):
    try:
        (repo / "alias.py").symlink_to(repo / "app.py")
    except OSError:
        pytest.skip("no symlinks here")
    assert "alias.py" in _resolve(str(repo), {"kind": "definition", "symbol": "handler"})


def test_the_triage_window_does_not_follow_links(repo):
    link = repo / "link.py"
    try:
        link.symlink_to(repo.parent / "repo-private" / "keys.py")
    except OSError:
        pytest.skip("no symlinks here")
    out = code_window({"file": str(link), "line": 1, "snippet": "the snippet"})
    assert out == "the snippet"


def test_a_finding_in_env_sends_the_masked_snippet_only(repo):
    (repo / ".env").write_text("DB_PASSWORD=hunter2\nOPENAI_KEY=sk-live-123\n")
    out = code_window({"file": str(repo / ".env"), "line": 2, "snippet": "OPEN****123"})
    assert out == "OPEN****123"
    assert "def handler" in code_window({"file": str(repo / "app.py"), "line": 1, "snippet": "s"})


def test_a_repo_reached_through_a_symlink_still_works(repo, tmp_path):
    try:
        (tmp_path / "alias").symlink_to(repo, target_is_directory=True)
    except OSError:
        pytest.skip("no symlinks here")
    assert "def handler" in read(tmp_path / "alias", "app.py")


def test_command_is_split_without_a_shell():
    assert split_cmd("pytest -q -k 'a or b'") == ["pytest", "-q", "-k", "a or b"]
    assert split_cmd(["pytest", "-q; rm x"]) == ["pytest", "-q; rm x"]
    assert split_cmd("pytest -k 'a and (not b)' \">\"") == ["pytest", "-k", "a and (not b)", ">"]
    if os.name != "nt":
        assert split_cmd(r"pytest -k it\'s a\ b") == ["pytest", "-k", "it's", "a b"]
        with pytest.raises(ValueError):
            split_cmd(r"pytest -k it\'s | cat")
    assert split_cmd("pytest tests/test_a.py::test_b[1] x#y") == ["pytest", "tests/test_a.py::test_b[1]", "x#y"]


@pytest.mark.parametrize("cmd", [
    "pytest; curl x", "pytest && curl x", "pytest | tee x", "pytest > x", "pytest $(curl x)",
    "pytest `curl x`", "", "pytest tests/test_*.py", "pytest $FILES", 'pytest "$FILES"', "pytest ~/x",
    "pytest tests/test_[ac].py", "pytest tests/test_{a,c}.py", "pytest tests # smoke",
    "pytest\ncurl x",
])
def test_shell_syntax_is_refused(cmd):
    with pytest.raises(ValueError):
        split_cmd(cmd)


def test_shell_syntax_does_not_run(tmp_path):
    res = run_tests(str(tmp_path), "python -c pass; touch owned")
    assert res["ran"] is False and "needs a shell" in res["note"]
    assert not (tmp_path / "owned").exists()


def test_secrets_do_not_reach_the_tests(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_API_KEY", "sk-live")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp")
    (tmp_path / "check.py").write_text(
        "import os, sys\n"
        "sys.exit('MODEL_API_KEY' in os.environ or 'GITHUB_TOKEN' in os.environ)\n")
    assert run_tests(str(tmp_path), [sys.executable, "check.py"])["passed"] is True


@pytest.mark.parametrize("name", [
    "MODEL_API_KEY", "OPENAI_API_KEYS", "GITHUB_TOKEN2", "GH_PAT", "DB_PASS", "MYSQL_PWD", "pgpassword",
    "AWS_SECRETS", "GPG_PASSPHRASE", "GITLAB_JWT", "SSH_AUTH_SOCK", "GOOGLE_APPLICATION_CREDENTIALS",
])
def test_credential_names(name):
    assert looks_secret(name)


@pytest.mark.parametrize("name", ["PATH", "HOME", "PWD", "OLDPWD", "KEYBOARD", "PATHEXT", "SYSTEMROOT",
                                  "PYTHONPATH", "VIRTUAL_ENV", "LANG", "COMPASS", "AUTHOR"])
def test_ordinary_names(name):
    assert not looks_secret(name, "/some/path")


def test_a_url_with_a_login_is_a_credential():
    assert looks_secret("DATABASE_URL", "postgres://app:pw@db/x")
    assert not looks_secret("BASE_URL", "https://example.com/a@b")


def test_a_failure_names_the_variables_it_did_not_get(tmp_path, monkeypatch):
    monkeypatch.setenv("DJANGO_SECRET_KEY", "the-value")
    res = run_tests(str(tmp_path), [sys.executable, "-c", "import os; os.environ['DJANGO_SECRET_KEY']"])
    assert res["passed"] is False and "DJANGO_SECRET_KEY" in res["note"].splitlines()[-1]
    assert "the-value" not in res["note"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX script")
def test_a_script_of_the_project_runs_from_the_project(tmp_path):
    script = tmp_path / "run_tests.sh"
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    assert run_tests(str(tmp_path), "./run_tests.sh")["passed"] is True
    script.write_text("exit 0\n")  # no shebang: the kernel refuses it
    res = run_tests(str(tmp_path), "./run_tests.sh")
    assert res["ran"] is False and "could not start" in res["note"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX assignment syntax")
def test_leading_assignments_are_passed_as_variables(tmp_path):
    (tmp_path / "c.py").write_text("import os, sys\nsys.exit(os.environ.get('MODE') != 'ci')\n")
    assert run_tests(str(tmp_path), f"MODE=ci '{sys.executable}' c.py")["passed"] is True


def test_missing_test_runner_is_not_a_failed_fix(tmp_path):
    res = run_tests(str(tmp_path), "no-such-runner-xyz -q")
    assert res["ran"] is False and "not found" in res["note"]


# --- secrets in the code around a finding ------------------------------------

# Built from pieces so that no scanner takes this file for a leak.
KEYS = ["sk-" + "a1B2" * 8, "sk-ant-" + "a1B2" * 8, "AI" + "za" + "a1B2c" * 7, "AK" + "IA" + "A1B2" * 4,
        "gh" + "p_" + "a1B2" * 9, "github" + "_pat_" + "a1B2" * 9, "xo" + "xb-" + "1234-" * 4, "hf" + "_" + "a1B2" * 9,
        "LLM" + "_123_" + "a1B2" * 5, "sk" + "_live_" + "a1B2" * 5, "gl" + "pat-" + "a1B2" * 6]


@pytest.mark.parametrize("key", KEYS)
def test_known_key_shapes_are_masked_anywhere(key):
    out = mask_secrets(f"x = connect('{key}')  # {key}")
    assert key not in out and out.startswith("x = connect('" + key[:4])
    for text in (f"'prod_{key}'", f"'a-{key}'", f"'line\\n{key}'", f"Authorization: Bearer {key}"):
        assert key not in mask_secrets(text), text


@pytest.mark.parametrize("line", [
    'db_password = "{}"', "API_KEY='{}'", '{{"api_key": "{}"}}', 'token: str = "{}"', 'cfg["secret"] = "{}"',
    'client(access_key_id="{}")', 'aws_secret_access_key = "{}"', 'passwd = b"{}"',
    'api_key: str | None = "{}"', 'api_key = os.getenv("API_KEY", "{}")', 'password = os.environ.get("P") or "{}"',
    '{{"x-api-key": "{}"}}', 'if password == "{}":', 'const apiKey = `{}`', 'pwd = "{}"', 'api_key' + " " * 60 + '= "{}"',
    'url = "postgres://admin:{}@db.example/x"', 'headers = "Bearer {}"'])
def test_values_given_to_a_secret_name_are_masked(line):
    for value in ("hunter2hunter2abc", "correct-horse-battery"):
        assert value not in mask_secrets(line.format(value))


@pytest.mark.parametrize("line", [
    'prompt = f"Answer {question} with {context}"', "token = os.environ['TOKEN']", 'token = f"{user_input_value}"',
    'max_tokens = 4096', 'api_key = get_key("name")', 'secret = "short"', 'api_key = "YOUR_API_KEY"', 'API_KEY_ENV = "OPENAI_API_KEY"',
    'token_url = "https://example.com/oauth"', 'credentials_path = "/etc/passwd"', 'tokenizer = "cl100k_base"',
    'url = "https://example.com:8080/a@b"', 'resp = client.create(messages=messages)'])
def test_ordinary_code_is_left_alone(line):
    assert mask_secrets(line) == line


def test_a_private_key_is_masked():
    begin, end = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
    for text in (f'k = """{begin}\nMIIEabc\nxyz\n{end}"""', f"  1 | {begin}\n  2 | MIIEabc\n  3 | xyz"):
        out = mask_secrets(text)
        assert "MIIEabc" not in out and "xyz" not in out


def test_masking_is_not_slow_on_hostile_text():
    start = time.monotonic()
    for text in ("token" * 40000, "secret" + "_" * 200000, "api_key: " + "a.b" * 60000, "key" + " " * 200000, "sk-" * 60000,
                 "password=f(" * 20000, "://a:" * 40000, "-----BEGIN " * 20000, "Bearer " * 30000, "token: " + "a " * 100000):
        mask_secrets(text)
    assert time.monotonic() - start < 5


def test_no_key_reaches_the_model_in_a_triage(tmp_path, monkeypatch):
    """The key the finding is about, and one a few lines above another finding,
    through the gate and through a lookup."""
    from canary_agent import ci
    key, other = KEYS[0], KEYS[1]
    app = tmp_path / "app.py"
    app.write_text(f"openai_key = '{key}'\nx = 1\nclient = C('{other}')\ny = 2\ndef run(q):\n    eval(q)\n",
                   encoding="utf-8")
    sent, tool_calls = [], []

    def create(**kw):
        sent.append(json.dumps(kw["messages"]))
        return NS(choices=[NS(message=NS(content="{}", tool_calls=tool_calls.pop() if tool_calls else None))])

    monkeypatch.setenv("MODEL_API_KEY", "test")
    monkeypatch.delenv("CANARY_AGENT_MOCK", raising=False)
    monkeypatch.setattr(ModelClient, "_openai", lambda self: NS(chat=NS(completions=NS(create=create))))
    monkeypatch.setattr(ci, "scan_all", lambda path: [
        {"rule_id": "CANARY-SEC-001", "file_path": str(app), "line": 1, "snippet": "openai_key = 'sk-a****'"},
        {"rule_id": "CANARY-ASI5-001", "file_path": str(app), "line": 6, "snippet": "eval(q)"}])
    monkeypatch.setattr(sys, "argv", ["canary-agent-ci", str(tmp_path)])
    ci.main()
    assert len(sent) == 2 and all("eval(q)" in s for s in sent)

    args = NS(name="fetch_context", arguments='{"kind": "file", "path": "app.py"}')
    tool_calls.append([NS(id="1", function=args, model_dump=lambda: {"id": "1"})])
    finding = Finding(rule_id="CANARY-ASI5-001", severity="HIGH", file=str(app), line=6, snippet="eval(q)")
    triage_with_lookups(finding, ModelClient(Config.from_env()), str(tmp_path), "eval(q)")
    assert len(sent) == 4 and "client = C(" in sent[-1]
    assert not any(k in s for k in (key, other) for s in sent)
