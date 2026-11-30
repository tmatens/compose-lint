"""No raw path-status call outside ``_safe_read``, unless it sits in a ``try``.

``Path.is_file()``, ``.exists()``, ``.is_symlink()`` and ``.is_dir()`` read as
a yes or no and raise for a directory that may not be searched or a name that
is too long. ``.stat()``, ``.lstat()`` and ``.resolve()`` raise for more.
Outside a ``try`` that catches ``OSError``, each one is a traceback waiting
for the right filesystem, and eight of them shipped (see
``tests/test_unusable_paths.py``). They were fixed one at a time before that,
which is how eight more were written.

So the rule is mechanical. A call to one of these names is allowed in
``_safe_read.py``, which is where the answer is worked out, or inside a
``try`` whose handlers catch ``OSError`` or wider. Everywhere else the code
asks ``_safe_read.status`` or one of its yes-or-no helpers and says what an
unusable path means there.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "compose_lint"

BANNED = frozenset(
    {"is_file", "is_dir", "exists", "is_symlink", "stat", "lstat", "resolve"}
)
HOME = "_safe_read.py"
_WIDE = frozenset({"OSError", "Exception", "BaseException", "EnvironmentError"})

# Calls that share a name with a banned one and ask nothing of a user's path.
ALLOWED = {
    # PyYAML's tag resolution, not a filesystem call.
    ("parser.py", "loader.resolve"),
    # The package's own rule docs, located from the package, never from input.
    ("explain.py", "packaged.is_file"),
    ("explain.py", "repo_copy.is_file"),
    ("explain.py", "Path(__file__).resolve"),
}


def _catches_oserror(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(isinstance(t, ast.Name) and t.id in _WIDE for t in types)


def _suppresses_oserror(node: ast.With) -> bool:
    for item in node.items:
        call = item.context_expr
        if not isinstance(call, ast.Call) or "suppress" not in ast.unparse(call.func):
            continue
        if any(isinstance(arg, ast.Name) and arg.id in _WIDE for arg in call.args):
            return True
    return False


def _unguarded(tree: ast.AST) -> list[tuple[int, str]]:
    """Every banned call not inside a ``try`` that catches ``OSError``."""
    found: list[tuple[int, str]] = []

    def visit(node: ast.AST, guarded: bool) -> None:
        if isinstance(node, ast.Try):
            covered = guarded or any(_catches_oserror(h) for h in node.handlers)
            for child in node.body:
                visit(child, covered)
            rest: list[ast.AST] = [*node.handlers, *node.orelse, *node.finalbody]
            for part in rest:
                visit(part, guarded)
            return
        if isinstance(node, ast.With) and _suppresses_oserror(node):
            guarded = True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in BANNED
            and not guarded
        ):
            found.append((node.lineno, ast.unparse(node.func)))
        for inner in ast.iter_child_nodes(node):
            visit(inner, guarded)

    visit(tree, False)
    return found


def _violations() -> list[str]:
    out: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        if path.name == HOME:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for line, call in _unguarded(tree):
            if (path.name, call) not in ALLOWED:
                out.append(f"{path.relative_to(SRC)}:{line}: {call}()")
    return out


def test_no_raw_path_status_call_outside_a_try() -> None:
    violations = _violations()
    assert not violations, (
        "These calls raise for a path that cannot be examined, and nothing "
        "here catches it. Ask compose_lint._safe_read (status, exists, "
        "is_file, is_dir, is_symlink, resolved) and say what an unusable "
        "path means at this site:\n  " + "\n  ".join(violations)
    )


def test_the_guard_sees_what_it_is_for() -> None:
    # Guards the walk: a pattern that matched nothing would pass the test above.
    source = """
def a(p):
    return p.is_file()

def b(p):
    try:
        return p.exists()
    except OSError:
        return False

def c(p):
    try:
        return p.lstat()
    except FileNotFoundError:
        return None

def d(p):
    with contextlib.suppress(OSError):
        return p.stat()

def e(p):
    try:
        pass
    except OSError:
        return p.resolve()
"""
    found = [call for _line, call in _unguarded(ast.parse(source))]
    assert found == ["p.is_file", "p.lstat", "p.resolve"]


def test_the_allowlist_has_no_dead_entries() -> None:
    present = set()
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        present |= {(path.name, call) for _line, call in _unguarded(tree)}
    assert present >= ALLOWED


def test_the_helpers_live_where_the_guard_exempts() -> None:
    names = {
        node.name
        for node in ast.parse((SRC / HOME).read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef)
    }
    assert {"status", "exists", "is_file", "is_dir", "is_symlink", "resolved"} <= names
