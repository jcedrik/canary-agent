"""What a hostile repo can make the agent read or run."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary_agent.context_agent import _resolve
from canary_agent.verify_tests import clean_env, run_tests, split_cmd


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


def test_a_repo_reached_through_a_symlink_still_works(repo, tmp_path):
    try:
        (tmp_path / "alias").symlink_to(repo, target_is_directory=True)
    except OSError:
        pytest.skip("no symlinks here")
    assert "def handler" in read(tmp_path / "alias", "app.py")


def test_command_is_split_without_a_shell():
    assert split_cmd("pytest -q -k 'a or b'") == ["pytest", "-q", "-k", "a or b"]
    assert split_cmd(["pytest", "-q; rm x"]) == ["pytest", "-q; rm x"]


@pytest.mark.parametrize("cmd", [
    "pytest; curl x", "pytest && curl x", "pytest | tee x", "pytest > x", "pytest $(curl x)",
    "pytest `curl x`", "",
])
def test_shell_syntax_is_refused(cmd):
    with pytest.raises(ValueError):
        split_cmd(cmd)


def test_shell_syntax_does_not_run(tmp_path):
    res = run_tests(str(tmp_path), f"{sys.executable} -c pass; touch owned")
    assert res["ran"] is False and "shell syntax" in res["note"]
    assert not (tmp_path / "owned").exists()


def test_secrets_do_not_reach_the_tests(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_API_KEY", "sk-live")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp")
    (tmp_path / "check.py").write_text(
        "import os, sys\n"
        "sys.exit('MODEL_API_KEY' in os.environ or 'GITHUB_TOKEN' in os.environ)\n")
    assert run_tests(str(tmp_path), [sys.executable, "check.py"])["passed"] is True


def test_clean_env_keeps_what_tools_need():
    env = {"PATH": "x", "HOME": "h", "KEYBOARD": "us", "SSH_AUTH_SOCK": "s",
           "AWS_SECRET_ACCESS_KEY": "s", "NPM_TOKEN": "t", "pgpassword": "p"}
    assert clean_env(env) == {"PATH": "x", "HOME": "h", "KEYBOARD": "us"}


def test_missing_test_runner_is_not_a_failed_fix(tmp_path):
    res = run_tests(str(tmp_path), "no-such-runner-xyz -q")
    assert res["ran"] is False and "not found" in res["note"]
