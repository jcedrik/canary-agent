"""Tests for the source-less SQL, template and shell detectors (offline, no key).

Each rule has true positives and safe look-alikes that must stay quiet."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary_agent.injection_rules import scan_source
from canary_agent.owasp import agentic_label
from canary_agent.rescan import detectors


def _hits(src):
    return [(f["rule_id"], f["line"]) for f in scan_source(src, "t.py")]


def _rules(src):
    return [f["rule_id"] for f in scan_source(src, "t.py")]


# ---------------------------------------------------------------- SQL (CWE-89)

@pytest.mark.parametrize("src,line", [
    # f-string straight into execute
    ('def f(cur, table):\n    cur.execute(f"SELECT * FROM {table} WHERE a = 1")\n', 2),
    # concatenation bound to a name, executed later
    ('def f(cur, uid):\n    q = "SELECT * FROM users WHERE id = " + uid\n    cur.execute(q)\n', 2),
    # %-formatting
    ('def f(cur, name):\n    cur.execute("DELETE FROM users WHERE name = \'%s\'" % name)\n', 2),
    # str.format
    ('def f(cur, v):\n    cur.execute("UPDATE t SET a = {} WHERE id = 1".format(v))\n', 2),
    # no SQL keyword in the fragment, but the built string reaches execute
    ('def f(cur, base, k, v):\n    q = base\n    q += f" AND {k} = \'{v}\'"\n    cur.execute(q)\n', 3),
    # wrapped in sqlalchemy.text()
    ('from sqlalchemy import text\ndef f(conn, w):\n    conn.execute(text("SELECT a FROM t WHERE " + w))\n', 3),
    # module-level template, formatted in a function, never executed here
    ('Q = "SELECT * FROM t WHERE a = \'%s\'"\ndef f(a):\n    return Q % a\n', 3),
    # a loop variable is not a safe local, even if a safe value was assigned first
    ('def f(cur, rows):\n    v = "?"\n    for v in rows:\n        cur.execute(f"DELETE FROM t WHERE a = {v}")\n', 4),
    # repeating a value does not make it safe
    ('def f(cur, w):\n    cur.execute("SELECT * FROM t WHERE " + w * 2)\n', 2),
    # a parameter that shadows a module constant is not the constant
    ('T = "users"\ndef f(cur, T):\n    cur.execute("SELECT * FROM " + T)\n', 3),
    # a joined list of column names is not a placeholder list
    ('def f(cur, cols):\n    cur.execute(f"SELECT {\', \'.join(cols)} FROM t")\n', 2),
])
def test_sql_true_positives(src, line):
    assert ("CANARY-SQL-001", line) in _hits(src)


@pytest.mark.parametrize("src", [
    # bound parameters
    'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n',
    # placeholder list built from "?" / "%s"
    'def f(cur, ids):\n    cur.execute(f"SELECT * FROM t WHERE id IN ({\',\'.join([\'?\'] * len(ids))})", ids)\n',
    'def f(cur, ids):\n    cur.execute("SELECT * FROM t WHERE id IN (%s)" % ", ".join("%s" for _ in ids), ids)\n',
    # only a count or a number is interpolated
    'def f(cur, n):\n    cur.execute(f"SELECT * FROM t LIMIT {int(n)}")\n',
    # a module constant table name
    'TABLE = "users"\ndef f(cur):\n    cur.execute("SELECT * FROM " + TABLE)\n',
    # SQL words in a log line or an exception message
    'def f(t):\n    logger.info(f"select rows from {t} finished")\n',
    'def f(t):\n    raise ValueError(f"cannot delete from {t}")\n',
    # a built string that is not SQL and is never executed
    'def f(name):\n    return f"hello {name}, update your settings"\n',
    # a retriever .query() is not a database call
    'def f(index, q):\n    return index.query(f"Tell me about {q}")\n',
    # a placeholder list computed into a local first
    'def f(cur, keys):\n    placeholders = ",".join("?" * len(keys))\n'
    '    cur.execute(f"DELETE FROM t WHERE k IN ({placeholders})", keys)\n',
    # a module prompt constant that shows SQL, formatted with the question
    'SQL_PROMPT = "Example: SELECT name FROM users WHERE id = 1. Question: %s"\n'
    'def f(q):\n    return SQL_PROMPT % q\n',
    # a text-to-SQL prompt that mentions SQL but is never executed
    'def f(self, dialect):\n    self.final_instructions = f"Write a {dialect} query: SELECT x FROM t"\n',
])
def test_sql_safe_lookalikes(src):
    assert "CANARY-SQL-001" not in _rules(src)


def test_sql_severity_depends_on_reaching_execute():
    executed = scan_source('def f(cur, t):\n    cur.execute(f"SELECT * FROM {t}")\n', "t.py")[0]
    built = scan_source('def f(t):\n    return f"SELECT * FROM {t}"\n', "t.py")[0]
    assert executed["severity"] == "High" and "line 2" in executed["message"]
    assert built["severity"] == "Medium"
    assert executed["cwe"] == "CWE-89"


@pytest.mark.parametrize("src,line", [
    # database-like receivers count as SQL sinks even without a SQL keyword
    ('def f(self, d):\n    self._conn.execute(f"SET home_directory=\'{d}\';")\n', 2),
    ('def f(_conn, t):\n    return _conn.execute(f"SHOW {t};").fetchall()\n', 2),
    ('def f(conn, w):\n    conn.cursor().execute("PRAGMA " + w)\n', 2),
    ('def f(db_session, w):\n    db_session.execute(f"VACUUM {w}")\n', 2),
])
def test_sql_execute_on_database_receiver(src, line):
    assert ("CANARY-SQL-001", line) in _hits(src)


@pytest.mark.parametrize("src", [
    # an agent or a code executor also has execute(): not SQL without a keyword
    'def f(agent, task):\n    return agent.execute(f"Plan the trip to {task}")\n',
    'def f(executor, code):\n    executor.execute(code + "\\n")\n',
])
def test_execute_on_non_database_receiver_is_not_sql(src):
    assert "CANARY-SQL-001" not in _rules(src)


def test_sql_keyword_on_non_database_receiver_is_medium():
    f = scan_source('def f(client, t):\n    client.execute(f"SELECT * FROM {t}")\n', "t.py")
    assert [(x["rule_id"], x["severity"]) for x in f] == [("CANARY-SQL-001", "Medium")]


def test_sql_one_finding_per_build():
    src = 'def f(c, a, b):\n    c.execute("SELECT * FROM t WHERE a=" + a + " AND b=" + b)\n'
    assert _hits(src) == [("CANARY-SQL-001", 2)]


# ---------------------------------------------------------------- templates

@pytest.mark.parametrize("src,line", [
    ('from jinja2 import Template\ndef f(t, **kw):\n    return Template(t).render(**kw)\n', 3),
    ('import jinja2\ndef f(t):\n    env = jinja2.Environment()\n    return env.from_string(t).render()\n', 4),
    ('from jinja2 import Environment\ndef f(t):\n    return Environment().from_string(t).render()\n', 3),
    ('from mako.template import Template\ndef f(t):\n    return Template(t).render()\n', 3),
    ('from django.template import Template\ndef f(t):\n    return Template(t)\n', 3),
    ('from flask import render_template_string, request\n'
     'def v():\n    return render_template_string("<p>" + request.args["n"] + "</p>")\n', 3),
    ('def f(t):\n    return PromptTemplate(template=t, input_variables=[], template_format="jinja2")\n', 2),
    ('def f(t):\n    return PromptTemplate.from_template(t, template_format="jinja2")\n', 2),
])
def test_ssti_true_positives(src, line):
    assert ("CANARY-SSTI-001", line) in _hits(src)


@pytest.mark.parametrize("src", [
    # constant template, data passed as render variables
    'from jinja2 import Template\ndef f(name):\n    return Template("Hello {{ name }}").render(name=name)\n',
    # sandboxed environment, inline or bound to an attribute
    'from jinja2.sandbox import SandboxedEnvironment\ndef f(t):\n    return SandboxedEnvironment().from_string(t).render()\n',
    'from jinja2.sandbox import SandboxedEnvironment\nclass A:\n    def __init__(self):\n'
    '        self.env = SandboxedEnvironment()\n    def r(self, t):\n        return self.env.from_string(t).render()\n',
    # string.Template only substitutes, it does not run code
    'from string import Template\ndef f(t):\n    return Template(t).substitute(a=1)\n',
    # an f-string prompt template is not a Jinja one
    'def f(t):\n    return PromptTemplate(template=t, input_variables=[])\n',
    # a subclass of the sandbox
    'import jinja2\nclass _StrictSandboxedEnvironment(jinja2.sandbox.SandboxedEnvironment):\n    pass\n'
    'def f(t):\n    return _StrictSandboxedEnvironment().from_string(t).render()\n',
    # from_string on a class that is not a Jinja environment
    'import jinja2\nfrom llama_cpp import LlamaGrammar\ndef f(g):\n    return LlamaGrammar.from_string(g)\n',
    'def f(env, t):\n    return env.from_string(t)\n',  # no jinja2 import in the module
    # render_template with a file name is the safe API
    'from flask import render_template\ndef v(name):\n    return render_template("page.html", name=name)\n',
])
def test_ssti_safe_lookalikes(src):
    assert "CANARY-SSTI-001" not in _rules(src)


@pytest.mark.parametrize("src,line", [
    # sandboxed in one function, a plain Environment in another
    ('from jinja2 import Environment\nfrom jinja2.sandbox import SandboxedEnvironment\n'
     'def a(t):\n    env = SandboxedEnvironment()\n    return env.from_string(t)\n'
     'def b(t):\n    env = Environment()\n    return env.from_string(t)\n', 8),
    # sandboxed, then reassigned to a plain Environment in the same scope
    ('from jinja2 import Environment\nfrom jinja2.sandbox import SandboxedEnvironment\n'
     'def f(t):\n    env = SandboxedEnvironment()\n    env = Environment()\n'
     '    return env.from_string(t)\n', 6),
    # self.env sandboxed in one class, plain in another
    ('from jinja2 import Environment\nfrom jinja2.sandbox import SandboxedEnvironment\n'
     'class A:\n    def __init__(self):\n        self.env = SandboxedEnvironment()\n'
     '    def r(self, t):\n        return self.env.from_string(t)\n'
     'class B:\n    def __init__(self):\n        self.env = Environment()\n'
     '    def r(self, t):\n        return self.env.from_string(t)\n', 12),
])
def test_sandbox_is_tracked_per_scope(src, line):
    hits = _hits(src)
    assert ("CANARY-SSTI-001", line) in hits
    assert len([h for h in hits if h[0] == "CANARY-SSTI-001"]) == 1


def test_module_level_sandbox_covers_functions():
    src = ('from jinja2.sandbox import SandboxedEnvironment\nENV = SandboxedEnvironment()\n'
           'def f(t):\n    return ENV.from_string(t)\n')
    assert "CANARY-SSTI-001" not in _rules(src)


def test_format_template_from_caller():
    src = 'def render(template, **kwargs):\n    return template.format(**kwargs)\n'
    f = scan_source(src, "t.py")
    assert [(x["rule_id"], x["line"], x["cwe"]) for x in f] == [("CANARY-SSTI-002", 2, "CWE-134")]


@pytest.mark.parametrize("src", [
    # a constant prompt, formatted with caller data
    'PROMPT = "Answer {q}"\ndef f(q):\n    return PROMPT.format(q=q)\n',
    # the parameter is the data, not the template
    'def f(name):\n    return "Hello {}".format(name)\n',
    # a parameter whose name says nothing about templates
    'def f(text, **kw):\n    return text.format(**kw)\n',
])
def test_format_safe_lookalikes(src):
    assert "CANARY-SSTI-002" not in _rules(src)


# ---------------------------------------------------------------- shell (CWE-78)

@pytest.mark.parametrize("src,line", [
    ('import os\ndef f(p):\n    os.system(f"rm -rf {p}")\n', 3),
    ('import os\ndef f(p):\n    return os.popen("ls " + p).read()\n', 3),
    ('import subprocess\ndef f(c):\n    subprocess.run(c, shell=True)\n', 3),
    ('import subprocess as sp\ndef f(c):\n    sp.Popen("git " + c, shell=True)\n', 3),
    ('from subprocess import check_output\ndef f(c):\n    check_output(c, shell=1)\n', 3),
    ('import subprocess\ndef f(c):\n    return subprocess.getoutput(c)\n', 3),
    ('import asyncio\nasync def f(c):\n    await asyncio.create_subprocess_shell(c)\n', 3),
    # outside any function, outside any agent tool
    ('import os, sys\nos.system("echo " + sys.argv[1])\n', 2),
])
def test_shell_true_positives(src, line):
    assert ("CANARY-SHELL-001", line) in _hits(src)


@pytest.mark.parametrize("src", [
    # argument list, no shell
    'import subprocess\ndef f(p):\n    subprocess.run(["ls", p])\n',
    # shell explicitly off
    'import subprocess\ndef f(c):\n    subprocess.run(c, shell=False)\n',
    # a constant command
    'import os\nos.system("ls -l")\n',
    'import subprocess\nsubprocess.run("make build", shell=True)\n',
    'CMD = "git status"\nimport os\ndef f():\n    os.system(CMD)\n',
    # a method that happens to be called system, not os.system
    'def f(llm, p):\n    return llm.system(p)\n',
    # exec-style, no shell
    'import asyncio\nasync def f(p):\n    await asyncio.create_subprocess_exec("ls", p)\n',
])
def test_shell_safe_lookalikes(src):
    assert "CANARY-SHELL-001" not in _rules(src)


@pytest.mark.parametrize("src", [
    # a constant command joined from constant pieces
    'import os\nos.system(" ".join(["ls", "-l"]))\n',
])
def test_shell_constant_join(src):
    assert "CANARY-SHELL-001" not in _rules(src)


# ---------------------------------------------------------------- plumbing

@pytest.mark.parametrize("src", [
    'import os, shlex\ndef f(p):\n    os.system("rm -rf " + shlex.quote(p))\n',
    'import os, shlex\ndef f(p):\n    os.system(f"ls {shlex.quote(p)}")\n',
    'import subprocess, shlex\ndef f(args):\n    subprocess.run(shlex.join(args), shell=True)\n',
    'import os, shlex\ndef f(args):\n    os.system(" ".join(shlex.quote(a) for a in args))\n',
])
def test_shell_quoted_with_shlex_is_low(src):
    f = [x for x in scan_source(src, "t.py") if x["rule_id"] == "CANARY-SHELL-001"]
    assert len(f) == 1 and f[0]["severity"] == "Low"
    assert "quoted with shlex, verify" in f[0]["message"]


def test_shell_partly_quoted_stays_high():
    src = 'import os, shlex\ndef f(a, b):\n    os.system(f"cp {shlex.quote(a)} {b}")\n'
    assert scan_source(src, "t.py")[0]["severity"] == "High"


@pytest.mark.parametrize("src,rule", [
    ('from subprocess import *\ndef f(c):\n    run(c, shell=True)\n', "CANARY-SHELL-001"),
    ('from os import *\ndef f(c):\n    system(c)\n', "CANARY-SHELL-001"),
    ('from jinja2 import *\ndef f(t):\n    return Template(t).render()\n', "CANARY-SSTI-001"),
])
def test_star_imports_resolved(src, rule):
    assert rule in _rules(src)


def test_syntax_error_returns_empty():
    assert scan_source("def (:\n", "t.py") == []


def test_agentic_mapping():
    assert agentic_label("CANARY-SHELL-001").startswith("ASI-05")
    assert agentic_label("CANARY-SSTI-001").startswith("ASI-05")
    assert agentic_label("CANARY-SQL-001") == "-"


def test_merged_into_scan_with_cwe(tmp_path):
    p = tmp_path / "app.py"
    p.write_text('import os\ndef f(p):\n    os.system("ls " + p)\n')
    found = [f for f in detectors(str(tmp_path)) if f["rule_id"] == "CANARY-SHELL-001"]
    assert len(found) == 1
    assert found[0]["cwe"] == "CWE-78" and found[0]["line"] == 3
    assert found[0]["snippet"] == 'os.system("ls " + p)'
