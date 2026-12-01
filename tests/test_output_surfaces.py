"""Every surface that prints text from a linted file, held to every lesson.

Three guards, each for a way the last defect of this kind got in:

1. **Each surface against the whole list.** ``tests/_hostile.py`` holds the
   text that has been printed wrongly before. Every surface below runs on
   every entry.
2. **The list of surfaces is complete.** Every option of every subcommand is
   classified here, and every function in ``src/`` that writes to stdout is
   registered. A new one fails the build until someone says what it prints
   and how that text is made safe.
3. **What ``init`` writes reads back.** Random names, long ones included,
   render and reload as themselves.

stderr has had the equivalent of (2) since everything on it was routed
through ``emit``. stdout did not, and ``init -o -`` was added printing
``##[`` as written, where ``--format json`` had escaped it since
GHSA-6f4g-xm8v-pgv6.
"""

from __future__ import annotations

import argparse
import ast
import json
import random
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from compose_lint import cli
from compose_lint._output import sanitize
from compose_lint.config_emit import render_config
from compose_lint.models import Finding, Severity
from tests._hostile import HOSTILE, compose_with
from tests._workflow_commands import processed

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src" / "compose_lint"

FILE = "compose.yml"


@dataclass(frozen=True)
class Surface:
    """One way of running compose-lint that prints text from the file."""

    name: str
    argv: tuple[str, ...]
    # How stdout is structured, for the check that the name survived intact.
    form: str = "text"


SURFACES = (
    Surface("check text", ("check", FILE)),
    Surface("check quiet", ("check", "--quiet", FILE)),
    Surface("check verbose", ("check", "--verbose", FILE)),
    Surface("check skipping suppressed", ("check", "--skip-suppressed", FILE)),
    Surface("check json", ("check", "--format", "json", FILE), "json"),
    Surface("check sarif", ("check", "--format", "sarif", FILE), "json"),
    Surface("check to named stdout", ("check", "-o", "-", FILE)),
    Surface(
        "check json to named stdout",
        ("check", "--format", "json", "-o", "-", FILE),
        "json",
    ),
    Surface("fix dry run", ("fix", FILE)),
    Surface("init to stdout", ("init", FILE, "-o", "-"), "yaml"),
)
_SURFACE_NAMES = {surface.name for surface in SURFACES}


# --- 1. each surface against the whole list -----------------------------


def _run(
    argv: tuple[str, ...],
    cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("NO_COLOR", "1")
    with pytest.raises(SystemExit) as stopped:
        cli.main(list(argv))
    captured = capsys.readouterr()
    code = stopped.value.code
    assert isinstance(code, int)
    return code, captured.out, captured.err


def _safe(stream: str, what: str) -> None:
    """Nothing a terminal or a CI log would act on, by the project's own tests.

    ``sanitize`` returns clean text unchanged, so text it would change is
    text that was not sanitized. ``processed`` is the model of which lines a
    CI runner acts on.
    """
    assert sanitize(stream) == stream, f"{what} holds text the sanitizer escapes"
    assert processed(stream) == [], f"{what} holds a line a CI runner acts on"
    assert "##[" not in stream, f"{what} holds a legacy command opener"
    assert "##vso[" not in stream.lower(), f"{what} holds an Azure command opener"


@pytest.mark.parametrize("surface", SURFACES, ids=lambda s: s.name)
@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_a_surface_prints_nothing_a_reader_acts_on(
    surface: Surface,
    label: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    name = HOSTILE[label]
    (tmp_path / FILE).write_text(compose_with(name), encoding="utf-8")

    code, out, err = _run(surface.argv, tmp_path, monkeypatch, capsys)

    assert code in (0, 1, 2)
    assert "Traceback" not in err
    _safe(out, f"{surface.name} stdout")
    _safe(err, f"{surface.name} stderr")
    if surface.form == "json" and out:
        json.loads(out)
    if surface.form == "yaml" and out:
        document = yaml.safe_load(out)
        assert set(document) == {"rules"}
        for rule in document["rules"].values():
            assert list(rule["exclude_services"]) == [name]


def test_the_fixtures_hold_the_names_they_claim() -> None:
    """Guard the list: a fixture that lost its payload proves nothing."""
    for label, name in HOSTILE.items():
        loaded = yaml.safe_load(compose_with(name))
        assert list(loaded["services"]) == [name], label


def test_the_check_can_see_an_unsafe_surface() -> None:
    """Guard the guard, on the text ``init -o -`` printed before the fix."""
    with pytest.raises(AssertionError):
        _safe('      "x##[error]boom": "TODO"\n', "sample")
    with pytest.raises(AssertionError):
        _safe("a‮b\n", "sample")
    with pytest.raises(AssertionError):
        _safe("  ::error::boom\n", "sample")
    _safe('      "x##\\u005berror]boom": "TODO"\n', "sample")


# --- 2a. every option is classified -------------------------------------
#
# An option either changes what is printed about a file, in which case a
# surface above runs it, or it does not, and the reason is written here.

_SAME_TEXT = (
    "selects what is graded or how it is judged; prints through a surface above"
)

OPTIONS: dict[tuple[str, str], str] = {
    # check
    ("check", "files"): "surface: check text",
    ("check", "output_format"): "surface: check json, check sarif",
    ("check", "quiet"): "surface: check quiet",
    ("check", "verbose"): "surface: check verbose",
    ("check", "skip_suppressed"): "surface: check skipping suppressed",
    # A PATH gets the same report a surface above prints, written to a file
    # with nothing added (tests/test_check_output.py). `-` is stdout.
    ("check", "output"): ("surface: check to named stdout, check json to named stdout"),
    ("check", "explain"): "prints a rule's own doc; no text from a linted file",
    ("check", "no_pager"): "how --explain is shown; no text from a linted file",
    ("check", "allow_partial_coverage"): _SAME_TEXT,
    ("check", "as_of"): _SAME_TEXT,
    ("check", "config"): _SAME_TEXT,
    ("check", "fail_on"): _SAME_TEXT,
    ("check", "no_env"): _SAME_TEXT,
    ("check", "no_merge_overrides"): _SAME_TEXT,
    ("check", "project_files"): _SAME_TEXT,
    ("check", "strict_config"): _SAME_TEXT,
    # fix
    ("fix", "files"): "surface: fix dry run",
    ("fix", "apply"): "writes the file in place; prints status through emit",
    ("fix", "only"): _SAME_TEXT,
    ("fix", "as_of"): _SAME_TEXT,
    ("fix", "config"): _SAME_TEXT,
    ("fix", "no_env"): _SAME_TEXT,
    ("fix", "no_merge_overrides"): _SAME_TEXT,
    ("fix", "project_files"): _SAME_TEXT,
    ("fix", "strict_config"): _SAME_TEXT,
    # init
    ("init", "file"): "surface: init to stdout",
    ("init", "output"): "surface: init to stdout",
    ("init", "force"): "whether an existing config is replaced; prints nothing",
    ("init", "no_env"): _SAME_TEXT,
    ("init", "no_merge_overrides"): _SAME_TEXT,
    ("init", "project_files"): _SAME_TEXT,
}


def _parser_options() -> set[tuple[str, str]]:
    parser = cli._build_parser()
    (subparsers,) = (
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    return {
        (command, action.dest)
        for command, sub in subparsers.choices.items()
        for action in sub._actions
        if action.dest != "help"
    }


def test_every_option_says_what_it_prints() -> None:
    """A new subcommand or option is classified before it can merge."""
    actual = _parser_options()
    unclassified = sorted(actual - set(OPTIONS))
    gone = sorted(set(OPTIONS) - actual)
    assert not unclassified, (
        "These options are not classified in OPTIONS. If one prints text from "
        "a linted file in a new way (a new format, a new place the report "
        "goes), add a Surface for it, so it runs against tests/_hostile.py. "
        f"If not, say why not:\n  {unclassified}"
    )
    assert not gone, f"OPTIONS lists options the parser no longer has: {gone}"


def test_every_named_surface_exists() -> None:
    for option, role in OPTIONS.items():
        if not role.startswith("surface: "):
            continue
        for name in role.removeprefix("surface: ").split(", "):
            assert name in _SURFACE_NAMES, (option, name)


def test_every_surface_is_reached_by_an_option() -> None:
    named = {
        name
        for role in OPTIONS.values()
        if role.startswith("surface: ")
        for name in role.removeprefix("surface: ").split(", ")
    }
    assert named == _SURFACE_NAMES


# --- 2b. every stdout writer is registered ------------------------------
#
# The function a stdout write sits in, and how the text it writes was made
# safe. `emit` is the one sink for stderr; stdout has several, so each is
# named.

STDOUT_WRITERS: dict[tuple[str, str], str] = {
    ("cli.py", "_stdout_print"): "the wrapper every writer below calls",
    ("cli.py", "_check"): (
        "the text report, sanitized field by field in formatters/text.py; "
        "JSON and SARIF through defuse_json; --explain prints a rule doc"
    ),
    ("cli.py", "_exit_2_with_envelope"): "JSON and SARIF through defuse_json",
    ("cli.py", "_run_fix"): "the dry-run diff, sanitized line by line",
    ("cli.py", "_print_init_config"): (
        "the config: names through config_emit._scalar, which escapes what "
        "sanitize would and breaks command openers"
    ),
    ("cli.py", "_emit"): "argparse help and usage, through sanitize",
}


def _stdout_writers(tree: ast.AST) -> set[str]:
    """Names of the functions in ``tree`` that hold a write to stdout."""
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def enclosing(node: ast.AST) -> str:
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node.name
        return "<module>"

    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = ast.unparse(node.func)
        bare_print = target == "print" and not any(
            keyword.arg == "file" and "stderr" in ast.unparse(keyword.value)
            for keyword in node.keywords
        )
        stream_write = "stdout" in target and target.endswith((".write", ".writelines"))
        if target == "_stdout_print" or bare_print or stream_write:
            found.add(enclosing(node))
    return found


def test_every_stdout_writer_is_registered() -> None:
    actual = {
        (path.name, function)
        for path in sorted(SRC.rglob("*.py"))
        for function in _stdout_writers(
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        )
    }
    new = sorted(actual - set(STDOUT_WRITERS))
    gone = sorted(set(STDOUT_WRITERS) - actual)
    assert not new, (
        "These functions write to stdout and are not in STDOUT_WRITERS. Text "
        "from a linted file must be sanitized before it reaches stdout: "
        "sanitize() for text, defuse_json() for JSON, config_emit for the "
        "config. Register the function with how its text is made safe, and "
        "add a Surface above if it prints file text in a new way:\n  "
        f"{new}"
    )
    assert not gone, f"STDOUT_WRITERS lists functions that no longer write: {gone}"


def test_the_writer_scan_can_see_each_kind_of_write() -> None:
    """Guard the guard."""
    sample = ast.parse(
        "import sys\n"
        "def a():\n    print('x')\n"
        "def b():\n    sys.stdout.write('x')\n"
        "def c():\n    _stdout_print('x')\n"
        "def d():\n    print('x', file=sys.stderr)\n"
        "def e():\n    (sys.stdout if f is None else f).write('x')\n"
    )
    assert _stdout_writers(sample) == {"a", "b", "c", "e"}


# --- 3. what init writes reads back -------------------------------------

_ALPHABETS = (
    "abcXYZ019._-",
    " :#[]{},&*!|>'\"%@`\\/?-",
    "\t\n\r\x00\x07\x1b\x7f\x85\x9b",
    "\xad؜᠎​‎  ‮⁦﻿￹",
    "\xe9服务\U0001f600\U000e0041",
    "##[##vso[::",
)


def _random_name(rng: random.Random) -> str:
    length = rng.choice((0, 1, 2, 5, 20, 200, 1000, 1024, 1025, 3000))
    length = rng.randint(max(0, length - 3), length + 3)
    alphabet = "".join(rng.sample(_ALPHABETS, rng.randint(1, len(_ALPHABETS))))
    return "".join(rng.choice(alphabet) for _ in range(length))


def _finding(name: str, rule: str = "CL-0002") -> Finding:
    return Finding(rule_id=rule, severity=Severity.CRITICAL, service=name, message="m")


@pytest.mark.parametrize("seed", range(8))
def test_any_name_renders_and_reloads_as_itself(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(150):
        name = _random_name(rng)
        text = render_config([_finding(name)])
        loaded = yaml.safe_load(text)
        assert list(loaded["rules"]["CL-0002"]["exclude_services"]) == [name], (
            seed,
            name.encode("unicode_escape")[:120],
        )
        _safe(text, "the rendered config")


@pytest.mark.parametrize("seed", range(4))
def test_many_names_in_one_config_all_reload(seed: int) -> None:
    rng = random.Random(1000 + seed)
    names = {_random_name(rng) for _ in range(40)}
    text = render_config([_finding(name) for name in names])

    loaded = yaml.safe_load(text)

    assert set(loaded["rules"]["CL-0002"]["exclude_services"]) == names
    _safe(text, "the rendered config")
