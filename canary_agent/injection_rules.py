"""Classic injection sinks that do not need a known taint source.

The taint engine (`taint.py`) only fires when a value comes from a source it
recognises (`input()`, `request.*`, an agent tool's parameters). Library code
in LLM frameworks receives model output and user text through ordinary
function parameters, so a SQL string built from a parameter, or a Jinja
template compiled from one, never reaches a taint sink. These rules look at
the shape of the call instead, the way the mainstream open-source tools do:

  CANARY-SQL-001   (CWE-89)   SQL text built with `+`, `%`, `.format()` or an
    f-string from a non-constant value. Same idea and same keyword regex as
    bandit B608 (hardcoded_sql_expressions); like Semgrep's
    `formatted-sql-query`, a built string that reaches `execute()` in the same
    function is reported even without a SQL keyword in its constant parts.
  CANARY-SSTI-001  (CWE-1336) a server-side template compiled from a
    non-constant string: `jinja2.Template(x)`, `env.from_string(x)`,
    `flask.render_template_string(x)`, `mako.template.Template(x)`,
    `django.template.Template(x)`, or a prompt template declared with
    `template_format="jinja2"`. These are the template constructions CodeQL's
    `py/template-injection` treats as sinks. A Jinja
    `SandboxedEnvironment` is the documented mitigation and is not reported.
  CANARY-SSTI-002  (CWE-134)  a `str.format` template that is a parameter of
    the function (`def f(template, **kw): template.format(**kw)`): a caller who
    controls the template can read attributes such as
    `{obj.__class__.__init__.__globals__}`.
  CANARY-SHELL-001 (CWE-78)   a command run through a shell, anywhere, with a
    non-constant command: `os.system`, `os.popen`, `subprocess.getoutput`,
    `asyncio.create_subprocess_shell`, or `subprocess.*` with a truthy
    `shell=`. These are bandit's B602/B605 call lists and Semgrep's
    `subprocess-shell-true`; CodeQL's `py/shell-command-constructed-from-input`
    is the same idea with library input as the source.

The rules are syntactic (AST, no dataflow across functions). They say "this is
built from something that is not a constant"; whether that something is
attacker-controlled is the triage model's question.
"""

from __future__ import annotations

import ast
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set

_CODE_EXT = (".py",)
_SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__", "build", "dist"}

# bandit B608's regex, verbatim (bandit/plugins/injection_sql.py, SIMPLE_SQL_RE).
_SQL_RE = re.compile(
    r"(select\s.*from\s|"
    r"delete\s+from\s|"
    r"insert\s+into\s.*values[\s(]|"
    r"update\s.*set\s)",
    re.IGNORECASE | re.DOTALL,
)
# Calls that run a SQL string. `query`, `sql` and `command` are left out: in LLM
# code they are as often a retriever or an agent as a database client.
_SQL_EXEC = {"execute", "executemany", "executescript", "exec_driver_sql",
             "read_sql", "read_sql_query", "mogrify"}
# `execute` and `executemany` are generic names (an agent, an executor, a tool):
# they count as a SQL sink only on a receiver named like a database handle.
_GENERIC_EXEC = {"execute", "executemany"}
_DB_RECEIVER = re.compile(r"^_*(\w+_)?(cur|cursor|conn|connection|con|db|database|session|engine)$",
                          re.IGNORECASE)
# Wrappers that pass a SQL string through unchanged (sqlalchemy.text).
_SQL_WRAP = {"text"}
# Interpolating these never carries text: a count, a number, a placeholder list.
_SAFE_CALLS = {"len", "int", "float", "bool", "range"}
_PLACEHOLDER = re.compile(r"^\s*(\?|%s|\$\d+|:\w+|@\w+)?\s*,?\s*$")
# A string bound to one of these names is model-facing text that happens to
# mention SQL (a text-to-SQL prompt), unless it is also executed.
_PROMPTISH = re.compile(r"(prompt|instruction|message|description|example)", re.IGNORECASE)
# Calls whose string argument is a message, not a query.
_LOG_ATTRS = {"debug", "info", "warning", "warn", "error", "exception",
              "critical", "log"}

# Commands that always go through a shell (bandit B605 list).
_SHELL_ALWAYS = {
    "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
    "popen2.popen2", "popen2.popen3", "popen2.popen4", "popen2.Popen3",
    "popen2.Popen4", "commands.getoutput", "commands.getstatusoutput",
    "subprocess.getoutput", "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
# subprocess calls that use a shell only with a truthy shell= (bandit B602 list).
_SHELL_OPTIONAL = {"subprocess.Popen", "subprocess.call", "subprocess.check_call",
                   "subprocess.check_output", "subprocess.run"}

_TEMPLATE_CLASSES = {"jinja2.Template", "jinja2.environment.Template",
                     "mako.template.Template", "django.template.Template",
                     "django.template.base.Template"}
_RENDER_STRING = {"flask.render_template_string", "flask.templating.render_template_string"}
_SANDBOX = re.compile(r"sandbox", re.IGNORECASE)
_STAR_TARGETS = _SHELL_ALWAYS | _SHELL_OPTIONAL | _TEMPLATE_CLASSES | _RENDER_STRING
_FMT_PARAM = re.compile(r"(template|tmpl|fmt|format_str)", re.IGNORECASE)


# ---------------------------------------------------------------- helpers

def _aliases(tree: ast.AST) -> Dict[str, str]:
    """Local name -> dotted origin, from every import in the module."""
    out: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name == "*":
                    # `from subprocess import *`: bind the sinks this module knows
                    for q in _STAR_TARGETS:
                        mod, _, attr = q.rpartition(".")
                        if mod == node.module:
                            out.setdefault(attr, q)
                    continue
                out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _qualname(func: ast.AST, aliases: Dict[str, str]) -> str:
    """`sp.run` -> `subprocess.run` when `import subprocess as sp`."""
    dotted = _dotted(func)
    if not dotted:
        return ""
    head, _, rest = dotted.partition(".")
    if head in aliases:
        head = aliases[head]
    return f"{head}.{rest}" if rest else head


def _last(func: ast.AST) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _str_consts(tree: ast.AST) -> Dict[str, str]:
    """Module-level names bound exactly once, to a string literal: name -> text."""
    counts: Dict[str, int] = {}
    literal: Dict[str, str] = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    counts[t.id] = counts.get(t.id, 0) + 1
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        literal[t.id] = node.value.value
    # a parameter or local of the same name shadows the constant: not fixed text
    shadowed: Set[str] = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = fn.args
            shadowed |= {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
            shadowed |= {x.arg for x in (a.vararg, a.kwarg) if x}
            shadowed |= {n.id for n in ast.walk(fn)
                         if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    return {n: v for n, v in literal.items() if counts[n] == 1 and n not in shadowed}


def _is_static(node: Optional[ast.AST], consts: Dict[str, str]) -> bool:
    """True when the value is fixed text: a literal, a module string constant,
    or a list/concatenation of those."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in consts
    if isinstance(node, ast.JoinedStr):
        return all(_is_static(v.value, consts) for v in node.values
                   if isinstance(v, ast.FormattedValue))
    if isinstance(node, ast.BinOp):
        return _is_static(node.left, consts) and _is_static(node.right, consts)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_static(e, consts) for e in node.elts)
    # " ".join(["ls", "-l"]): constant pieces joined by a constant separator
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "join" and len(node.args) == 1 and not node.keywords:
        return _is_static(node.func.value, consts) and _is_static(node.args[0], consts)
    return False


def _finding(rule, sev, cwe, asi, line, filename, msg):
    return {"rule_id": rule, "severity": sev, "cwe": cwe, "owasp_agentic": asi,
            "owasp_llm": "LLM05",  # Improper Output Handling (2025)
            "file": filename, "line": line, "message": msg}


def _parents(tree: ast.AST) -> Dict[ast.AST, ast.AST]:
    out = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            out[child] = node
    return out


def _functions(tree: ast.AST) -> Iterable[ast.AST]:
    yield tree
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node


def _own_nodes(scope: ast.AST) -> Iterable[ast.AST]:
    """Nodes of a function (or module) body, without descending into nested
    function or class definitions: each scope is scanned once, as itself."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))


# ---------------------------------------------------------------- SQL

def _placeholder(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) \
        and bool(_PLACEHOLDER.match(node.value)) and bool(node.value.strip(" ,"))


def _safe_piece(node: ast.AST, consts: Dict[str, str],
                safe_names: Set[str] = frozenset()) -> bool:
    """An interpolated value that cannot carry SQL text."""
    if _is_static(node, consts):
        return True
    if isinstance(node, ast.Name) and node.id in safe_names:
        return True
    if isinstance(node, ast.Call):
        name = _last(node.func)
        if name in _SAFE_CALLS:
            return True
        # ", ".join(["?"] * n) / ",".join("%s" for _ in rows): a placeholder list
        if name == "join" and len(node.args) == 1:
            arg = node.args[0]
            if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
                side = arg.left if isinstance(arg.left, (ast.List, ast.Constant)) else arg.right
                elts = side.elts if isinstance(side, ast.List) else [side]
                return bool(elts) and all(_placeholder(e) for e in elts)
            if isinstance(arg, (ast.ListComp, ast.GeneratorExp)):
                return _placeholder(arg.elt)
    # "?, " * n: fixed text repeated
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return any(isinstance(x, ast.Constant) and isinstance(x.value, str)
                   for x in (node.left, node.right))
    return False


def _const_text(node: ast.AST, consts: Dict[str, str]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    return None


def _sql_build(node: ast.AST, consts: Dict[str, str]):
    """If `node` builds a string, return (constant text, dynamic pieces)."""
    if isinstance(node, ast.JoinedStr):
        text = "".join(v.value for v in node.values
                       if isinstance(v, ast.Constant) and isinstance(v.value, str))
        dyn = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        return text, dyn
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) \
            and _const_text(node.left, consts) is not None:
        right = node.right
        dyn = list(right.elts) if isinstance(right, ast.Tuple) else \
            list(right.values) if isinstance(right, ast.Dict) else [right]
        return _const_text(node.left, consts), dyn
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        leaves: List[ast.AST] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
                stack += [cur.right, cur.left]
            else:
                leaves.append(cur)
        if not any(isinstance(x, ast.JoinedStr) or _const_text(x, consts) is not None
                   for x in leaves):
            return None
        text, dyn = "", []
        for x in leaves:
            if _const_text(x, consts) is not None:
                text += _const_text(x, consts)
            elif isinstance(x, ast.JoinedStr):
                t, d = _sql_build(x, consts)
                text += t
                dyn += d
            else:
                dyn.append(x)
        return text, dyn
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format" and _const_text(node.func.value, consts) is not None:
        return (_const_text(node.func.value, consts),
                list(node.args) + [k.value for k in node.keywords])
    return None


def _is_message(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> bool:
    """The string is a log line, a print, or an exception message."""
    cur = node
    while cur in parents:
        cur = parents[cur]
        if isinstance(cur, ast.Raise):
            return True
        if isinstance(cur, ast.Call):
            name = _last(cur.func)
            if name == "print" or (isinstance(cur.func, ast.Attribute) and name in _LOG_ATTRS):
                return True
        if isinstance(cur, ast.stmt):
            return False
    return False


def _db_receiver(func: ast.AST) -> bool:
    """`cur.execute`, `self._conn.execute`, `conn.cursor().execute`."""
    if not isinstance(func, ast.Attribute):
        return False
    recv = func.value
    name = _last(recv.func) if isinstance(recv, ast.Call) else _last(recv)
    return bool(_DB_RECEIVER.match(name))


def _sql_sink_arg(call: ast.Call) -> Optional[ast.AST]:
    name = _last(call.func)
    if name not in _SQL_EXEC or not call.args:
        return None
    if name in _GENERIC_EXEC and not _db_receiver(call.func):
        return None
    arg = call.args[0]
    if isinstance(arg, ast.Call) and _last(arg.func) in _SQL_WRAP and arg.args:
        arg = arg.args[0]
    return arg


def _scan_sql(tree, consts, parents, filename) -> List[Dict[str, Any]]:
    out = []
    for scope in _functions(tree):
        nodes = list(_own_nodes(scope))
        # names passed to an execute-like call in this scope, and direct args
        executed: Dict[str, int] = {}
        direct: Dict[int, int] = {}
        for n in nodes:
            if isinstance(n, ast.Call):
                arg = _sql_sink_arg(n)
                if isinstance(arg, ast.Name):
                    executed.setdefault(arg.id, n.lineno)
                elif arg is not None:
                    direct[id(arg)] = n.lineno
        # string builds bound to a name or attribute (x = ..., self.x = ..., x += ...)
        bound: Dict[int, str] = {}
        assigned: Dict[str, List[ast.AST]] = {}
        for n in nodes:
            if isinstance(n, ast.Assign) and len(n.targets) == 1:
                target = n.targets[0]
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign)) and n.value is not None:
                target = n.target
            else:
                continue
            name = _dotted(target)
            if name:
                bound[id(n.value)] = name
                assigned.setdefault(name, []).append(n.value)
        # locals that only ever hold a placeholder list or a number:
        # placeholders = ",".join("?" * len(keys)). A name also bound another
        # way (a parameter, a loop variable, `with ... as`) is not one of them.
        stores: Dict[str, int] = {}
        for n in nodes:
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                stores[n.id] = stores.get(n.id, 0) + 1
        params = _params(scope)
        safe_names = {k for k, vals in assigned.items()
                      if k not in params and stores.get(k, 0) == len(vals)
                      and all(_safe_piece(v, consts) for v in vals)}
        for n in nodes:
            built = _sql_build(n, consts)
            if built is None:
                continue
            # only the outermost build: a nested piece is reported with its parent
            if _sql_build(parents.get(n), consts) is not None:
                continue
            text, dyn = built
            if all(_safe_piece(d, consts, safe_names) for d in dyn):
                continue
            target = bound.get(id(n), "")
            sink_line = direct.get(id(n)) or executed.get(target)
            keyword = bool(_SQL_RE.search(text))
            if not keyword and not sink_line:
                continue
            # a prompt template constant formatted with data: SQL_PROMPT % q
            source = n.func.value if isinstance(n, ast.Call) else \
                n.left if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) else None
            names = [target.rsplit(".", 1)[-1]] + \
                ([source.id] if isinstance(source, ast.Name) else [])
            if not sink_line and (_is_message(n, parents)
                                  or any(_PROMPTISH.search(x) for x in names if x)):
                continue
            where = (f"reaches a SQL execute on line {sink_line}" if sink_line
                     else "looks like SQL")
            out.append(_finding(
                "CANARY-SQL-001", "High" if sink_line else "Medium", "CWE-89", "",
                n.lineno, filename,
                f"SQL text is built from a non-constant value and {where}. If that "
                "value carries model or user input, it is SQL injection. Pass values "
                "as bound parameters (cursor.execute(sql, params)) and allow-list "
                "identifiers such as table or column names."))
    return out


# ---------------------------------------------------------------- templates

def _bindings(nodes: Iterable[ast.AST], prefix: str = "") -> Dict[str, List[bool]]:
    """name -> one flag per assignment to it: True when the value is a sandboxed
    Jinja environment. Only targets starting with `prefix` are kept."""
    out: Dict[str, List[bool]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            targets = [node.target]
        else:
            continue
        sandboxed = isinstance(node.value, ast.Call) and bool(_SANDBOX.search(_last(node.value.func)))
        for t in targets:
            d = _dotted(t)
            if d and d.startswith(prefix):
                out.setdefault(d, []).append(sandboxed)
    return out


def _is_sandboxed(name: str, local: Dict[str, List[bool]], module: Dict[str, List[bool]],
                  klass: Dict[str, List[bool]]) -> bool:
    """True only when every assignment to the receiver, in the scope that owns
    it, is a sandboxed environment: `self.x` in its class, a plain name in its
    function, or in the module when the function never assigns it."""
    if name.startswith("self."):
        flags = klass.get(name)
    elif "." in name:
        return False
    else:
        flags = local.get(name) if name in local else module.get(name)
    return bool(flags) and all(flags)


def _template_arg(call: ast.Call, *names: str) -> Optional[ast.AST]:
    if call.args:
        return call.args[0]
    for k in call.keywords:
        if k.arg in names:
            return k.value
    return None


def _params(fn: ast.AST) -> Set[str]:
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return set()
    a = fn.args
    return {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}


def _scan_templates(tree, aliases, consts, filename) -> List[Dict[str, Any]]:
    out = []
    uses_jinja = any(v == "jinja2" or v.startswith("jinja2.") for v in aliases.values())
    module_bind = _bindings(_own_nodes(tree))
    # self.x bindings per class, from every method of that class
    class_bind: Dict[ast.AST, Dict[str, List[bool]]] = {}
    owner: Dict[ast.AST, ast.AST] = {}
    for cls in ast.walk(tree):
        if isinstance(cls, ast.ClassDef):
            class_bind[cls] = _bindings(ast.walk(cls), "self.")
            for item in cls.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    owner[item] = cls
    for scope in _functions(tree):
        params = _params(scope)
        local_bind = _bindings(_own_nodes(scope)) if scope is not tree else module_bind
        self_bind = class_bind.get(owner.get(scope), {})
        for n in _own_nodes(scope):
            if not isinstance(n, ast.Call):
                continue
            q = _qualname(n.func, aliases)
            last = _last(n.func)
            what = None
            if q in _TEMPLATE_CLASSES:
                arg, what = _template_arg(n, "source", "text", "template_string"), f"{q}()"
            elif q in _RENDER_STRING:
                arg, what = _template_arg(n, "source"), "render_template_string()"
            elif last == "from_string" and isinstance(n.func, ast.Attribute) and uses_jinja:
                recv = n.func.value
                # Foo.from_string() on a class imported from elsewhere (a grammar,
                # a config) is not a Jinja environment
                head = _dotted(recv.func if isinstance(recv, ast.Call) else recv).split(".")[0]
                if head in aliases and not aliases[head].startswith("jinja2"):
                    continue
                # SandboxedEnvironment and subclasses named after it
                if isinstance(recv, ast.Call) and _SANDBOX.search(_last(recv.func)):
                    continue
                if _is_sandboxed(_dotted(recv), local_bind, module_bind, self_bind):
                    continue
                arg, what = _template_arg(n, "source"), "Environment.from_string()"
            elif any(k.arg == "template_format" and isinstance(k.value, ast.Constant)
                     and k.value.value == "jinja2" for k in n.keywords):
                arg, what = _template_arg(n, "template"), f'{last}(template_format="jinja2")'
            if what is not None:
                if arg is None or _is_static(arg, consts):
                    continue
                out.append(_finding(
                    "CANARY-SSTI-001", "High", "CWE-1336", "ASI-05 Code Execution",
                    n.lineno, filename,
                    f"A server-side template is compiled from a non-constant string "
                    f"({what}). If that string carries model or user input, template "
                    "syntax runs on the server (SSTI). Keep the template constant and "
                    "pass data as render variables, or use "
                    "jinja2.sandbox.SandboxedEnvironment."))
                continue
            # str.format on a template that is a parameter of this function
            if last in ("format", "format_map") and isinstance(n.func, ast.Attribute) \
                    and isinstance(n.func.value, ast.Name) and n.func.value.id in params \
                    and _FMT_PARAM.search(n.func.value.id):
                out.append(_finding(
                    "CANARY-SSTI-002", "Medium", "CWE-134", "",
                    n.lineno, filename,
                    f"`{n.func.value.id}.{last}()` formats a template passed in by the "
                    "caller. A caller who controls the template can read object "
                    "attributes ({x.__class__.__init__.__globals__}). Reject templates "
                    "with attribute or index access before formatting."))
    return out


# ---------------------------------------------------------------- shell

def _shell_truthy(call: ast.Call) -> bool:
    """bandit's has_shell(): a literal falsy value is off, anything else is on."""
    for k in call.keywords:
        if k.arg != "shell":
            continue
        v = k.value
        if isinstance(v, ast.Constant):
            return bool(v.value)
        if isinstance(v, (ast.List, ast.Tuple)):
            return bool(v.elts)
        if isinstance(v, ast.Dict):
            return bool(v.keys)
        if isinstance(v, ast.Name) and v.id in ("False", "None"):
            return False
        return True
    return False


def _scan_shell(tree, aliases, consts, filename) -> List[Dict[str, Any]]:
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        q = _qualname(n.func, aliases)
        if q in _SHELL_ALWAYS:
            pass
        elif q in _SHELL_OPTIONAL and _shell_truthy(n):
            pass
        else:
            continue
        cmd = _template_arg(n, "args", "cmd", "command")
        if cmd is None or _is_static(cmd, consts):
            continue
        if _shlex_quoted(cmd, aliases, consts):
            out.append(_finding(
                "CANARY-SHELL-001", "Low", "CWE-78", "ASI-05 Code Execution",
                n.lineno, filename,
                f"{q}() runs a command built from non-constant values through a "
                "shell; every value is quoted with shlex, verify. Quoting is easy "
                "to get wrong (a quoted option can still be an option); an "
                "argument list without shell=True removes the question."))
            continue
        out.append(_finding(
            "CANARY-SHELL-001", "High", "CWE-78", "ASI-05 Code Execution",
            n.lineno, filename,
            f"{q}() runs a non-constant command through a shell. If any part of it "
            "carries model or user input, shell metacharacters run extra commands. "
            "Pass an argument list without shell=True (subprocess.run([...])) and "
            "never build the command string from input."))
    return out


_QUOTERS = {"shlex.quote", "shlex.join", "pipes.quote"}


def _shlex_quoted(cmd: ast.AST, aliases: Dict[str, str], consts: Dict[str, str]) -> bool:
    """Every non-constant piece of the command goes through shlex.quote/join."""
    def quoted(x):
        return isinstance(x, ast.Call) and _qualname(x.func, aliases) in _QUOTERS
    if quoted(cmd):
        return True
    # " ".join(shlex.quote(a) for a in args) / " ".join(["git", shlex.quote(x)])
    if isinstance(cmd, ast.Call) and _last(cmd.func) == "join" and len(cmd.args) == 1:
        arg = cmd.args[0]
        if isinstance(arg, (ast.ListComp, ast.GeneratorExp)):
            return quoted(arg.elt)
        if isinstance(arg, (ast.List, ast.Tuple)):
            dyn = [e for e in arg.elts if not _is_static(e, consts)]
            return bool(dyn) and all(quoted(e) for e in dyn)
        return False
    built = _sql_build(cmd, consts)
    if built is None:
        return False
    dyn = [d for d in built[1] if not _is_static(d, consts)]
    return bool(dyn) and all(quoted(d) for d in dyn)


# ---------------------------------------------------------------- entry points

def scan_source(src: str, filename: str) -> List[Dict[str, Any]]:
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return []
    aliases = _aliases(tree)
    consts = _str_consts(tree)
    parents = _parents(tree)
    out = (_scan_sql(tree, consts, parents, filename)
           + _scan_templates(tree, aliases, consts, filename)
           + _scan_shell(tree, aliases, consts, filename))
    seen, uniq = set(), []
    for f in sorted(out, key=lambda f: (f["line"], f["rule_id"])):
        key = (f["rule_id"], f["line"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


def scan_path(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if os.path.isfile(path):
        files = [path]
    else:
        files = []
        for dp, dn, fn in os.walk(path):
            dn[:] = [d for d in dn if d not in _SKIP]
            files += [os.path.join(dp, f) for f in fn if f.endswith(_CODE_EXT)]
    for fp in files:
        try:
            with open(fp, encoding="utf-8", errors="replace") as fh:
                out.extend(scan_source(fh.read(), fp))
        except OSError:
            continue
    return out
