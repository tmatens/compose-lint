"""A variable has the value Compose gives it.

Three ways compose-lint read a different value from the one Compose deploys,
each a run that passed over ``privileged: true``:

1. **The wrong ``.env``.** When a ``COMPOSE_FILE`` list in ``./.env`` starts
   with a file in another directory, Compose still applies what ``./.env``
   sets, ahead of the ``.env`` beside that first file. compose-lint read only
   the second.
2. **A quoted value with something after it.** ``K="true" # note`` is
   ``true`` to Compose. compose-lint took the quotes as part of the value
   unless the line also ended with one.
3. **A colon for the separator.** ``K: true`` is ``K=true`` to Compose and
   was a skipped line here.

Every expectation below was measured on Compose 5.8.1. Where Compose is
installed the tests ask it again, so a table that has drifted from Compose
fails as loudly as code that has drifted from the table.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from compose_lint import cli
from compose_lint._env_file import parse_env
from tests.oracle_harness import compose_argv, oracle_version

if TYPE_CHECKING:
    from pathlib import Path


def _compose_is_new_enough() -> bool:
    version = oracle_version()
    if version is None:
        return False
    try:
        major, minor = (int(part) for part in version.lstrip("v").split(".")[:2])
    except ValueError:
        return False
    return (major, minor) >= (5, 5)


needs_compose = pytest.mark.skipif(
    not _compose_is_new_enough(), reason="needs Compose 5.5 or later to compare with"
)


def _compose(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "")}
    return subprocess.run(
        [*compose_argv(env), *args, "config", "--format", "json"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


# --- 1. which .env ------------------------------------------------------

VAR = "${PRIV:-false}"


def _service(name: str = "web", value: str = VAR) -> str:
    return f"services:\n  {name}:\n    image: nginx:1.27\n    privileged: {value}\n"


@dataclass(frozen=True)
class Layout:
    """A project spread over directories, and whether it deploys privileged."""

    name: str
    files: dict[str, str]
    privileged: bool
    compose_args: tuple[str, ...] = ()
    lint_args: tuple[str, ...] = ()
    links: dict[str, str] = field(default_factory=dict)


_LIST = "COMPOSE_FILE=sub/base.yml\n"
_INCLUDE = "include:\n  - sub/inc.yml\nservices:\n  main:\n    image: nginx:1.27\n"
_EXTENDS = (
    "services:\n  web:\n    extends:\n      file: sub/base.yml\n      service: base\n"
)

LAYOUTS = (
    # The list starts in sub/: ./.env wins, sub/.env fills in what it leaves.
    Layout(
        "list in sub, set only above",
        {".env": _LIST + "PRIV=true\n", "sub/base.yml": _service()},
        True,
    ),
    Layout(
        "list in sub, true above and false beside",
        {
            ".env": _LIST + "PRIV=true\n",
            "sub/base.yml": _service(),
            "sub/.env": "PRIV=false\n",
        },
        True,
    ),
    Layout(
        "list in sub, false above and true beside",
        {
            ".env": _LIST + "PRIV=false\n",
            "sub/base.yml": _service(),
            "sub/.env": "PRIV=true\n",
        },
        False,
    ),
    Layout(
        "list in sub, set only beside",
        {".env": _LIST, "sub/base.yml": _service(), "sub/.env": "PRIV=true\n"},
        True,
    ),
    Layout(
        "list of two starting in sub, set only above",
        {
            ".env": "COMPOSE_FILE=sub/base.yml:over.yml\nPRIV=true\n",
            "sub/base.yml": _service(value="false"),
            "over.yml": _service(),
        },
        True,
    ),
    Layout(
        "a file of the list is named, set only above",
        {
            ".env": "COMPOSE_FILE=sub/base.yml:compose.yml\nPRIV=true\n",
            "sub/base.yml": _service(),
            "compose.yml": _service("other", "false"),
        },
        True,
        lint_args=("compose.yml",),
    ),
    # The list starts here: the project directory is this one, and sub/.env
    # is not the project's.
    Layout(
        "list starting here, set only in sub",
        {
            ".env": "COMPOSE_FILE=compose.yml:sub/over.yml\n",
            "compose.yml": _service(value="false"),
            "sub/over.yml": _service(),
            "sub/.env": "PRIV=true\n",
        },
        False,
    ),
    Layout(
        "list starting here, set here",
        {
            ".env": "COMPOSE_FILE=compose.yml:sub/over.yml\nPRIV=true\n",
            "compose.yml": _service(value="false"),
            "sub/over.yml": _service(),
        },
        True,
    ),
    # -f names the project: only the first file's directory counts.
    Layout(
        "-f into sub, set only above",
        {".env": "PRIV=true\n", "sub/base.yml": _service()},
        False,
        compose_args=("-f", "sub/base.yml"),
        lint_args=("-f", "sub/base.yml"),
    ),
    Layout(
        "-f into sub, true above and false beside",
        {".env": "PRIV=true\n", "sub/base.yml": _service(), "sub/.env": "PRIV=false\n"},
        False,
        compose_args=("-f", "sub/base.yml"),
        lint_args=("-f", "sub/base.yml"),
    ),
    Layout(
        "-f into sub, false above and true beside",
        {".env": "PRIV=false\n", "sub/base.yml": _service(), "sub/.env": "PRIV=true\n"},
        True,
        compose_args=("-f", "sub/base.yml"),
        lint_args=("-f", "sub/base.yml"),
    ),
    Layout(
        "a path into sub, false above and true beside",
        {".env": "PRIV=false\n", "sub/base.yml": _service(), "sub/.env": "PRIV=true\n"},
        True,
        compose_args=("-f", "sub/base.yml"),
        lint_args=("sub/base.yml",),
    ),
    Layout(
        "-f two directories, set beside the first",
        {
            "a/base.yml": _service(value="false"),
            "b/over.yml": _service(),
            "a/.env": "PRIV=true\n",
        },
        True,
        compose_args=("-f", "a/base.yml", "-f", "b/over.yml"),
        lint_args=("-f", "a/base.yml", "-f", "b/over.yml"),
    ),
    Layout(
        "-f two directories, set beside the second",
        {
            "a/base.yml": _service(value="false"),
            "b/over.yml": _service(),
            "b/.env": "PRIV=true\n",
        },
        False,
        compose_args=("-f", "a/base.yml", "-f", "b/over.yml"),
        lint_args=("-f", "a/base.yml", "-f", "b/over.yml"),
    ),
    # include: and extends: across directories.
    Layout(
        "include, set only above",
        {
            "compose.yml": _INCLUDE,
            "sub/inc.yml": _service("inc"),
            ".env": "PRIV=true\n",
        },
        True,
    ),
    Layout(
        "include, set only beside the included file",
        {
            "compose.yml": _INCLUDE,
            "sub/inc.yml": _service("inc"),
            "sub/.env": "PRIV=true\n",
        },
        True,
    ),
    Layout(
        "include, false above and true beside",
        {
            "compose.yml": _INCLUDE,
            "sub/inc.yml": _service("inc"),
            ".env": "PRIV=false\n",
            "sub/.env": "PRIV=true\n",
        },
        False,
    ),
    Layout(
        "extends, set only above",
        {
            "compose.yml": _EXTENDS,
            "sub/base.yml": _service("base"),
            ".env": "PRIV=true\n",
        },
        True,
    ),
    Layout(
        "extends, set only beside the base",
        {
            "compose.yml": _EXTENDS,
            "sub/base.yml": _service("base"),
            "sub/.env": "PRIV=true\n",
        },
        False,
    ),
)


def _build(layout: Layout, root: Path) -> None:
    (root / ".git").mkdir()
    for relative, text in layout.files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def _reports_privileged(
    args: tuple[str, ...],
    cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> bool:
    monkeypatch.chdir(cwd)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["check", "--format", "json", *args])
    out = capsys.readouterr().out
    assert stopped.value.code in (0, 1), out
    return any(f["rule_id"] == "CL-0002" for f in json.loads(out)["findings"])


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: layout.name)
def test_privileged_is_reported_exactly_when_compose_deploys_it(
    layout: Layout,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(layout, tmp_path)

    reported = _reports_privileged(layout.lint_args, tmp_path, monkeypatch, capsys)

    assert reported is layout.privileged


@needs_compose
@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: layout.name)
def test_compose_still_deploys_what_the_table_says(
    layout: Layout, tmp_path: Path
) -> None:
    _build(layout, tmp_path)

    result = _compose(list(layout.compose_args), tmp_path)

    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"].values()
    deployed = any(service.get("privileged") is True for service in services)
    assert deployed is layout.privileged


def test_the_banner_names_both_env_files_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both are read for values, so both are declared (ADR-026 section 5)."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "sub").mkdir()
    (tmp_path / ".env").write_text(_LIST + "PRIV=true\n")
    (tmp_path / "sub" / ".env").write_text("OTHER=1\n")
    (tmp_path / "sub" / "base.yml").write_text(_service())
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit):
        cli.main(["check"])
    out = capsys.readouterr().out

    banner = next(line for line in out.splitlines() if line.startswith("files:"))
    assert ".env" in banner
    assert os.path.join("sub", ".env") in banner


# --- 2 and 3. how a line of .env is read --------------------------------
#
# The line, and the value Compose 5.8.1 gives K. None: K is not set.

FORMS: tuple[tuple[str, str | None], ...] = (
    # A quoted value ends at its closing quote.
    ('K="a" # note\n', "a"),
    ("K='a' # note\n", "a"),
    ('K="a"#note\n', "a"),
    ("K='a'#note\n", "a"),
    ('K="a"\t# note\n', "a"),
    ('K="a" # note "b"\n', "a"),
    ('export K="a" # note\n', "a"),
    ('K = "a" # note\n', "a"),
    ('K= "a" # note\n', "a"),
    ('K="a" # note\r\n', "a"),
    ('K="" # note\n', ""),
    ("K='' # note\n", ""),
    ('K="a#b" # note\n', "a#b"),
    ('K="a\\"b" # note\n', 'a"b'),
    ('K="a\\nb" # note\n', "a\nb"),
    ("K='a'  \n", "a"),
    ('K="a"   \n', "a"),
    # What follows the closing quote is the next statement.
    ('K="a"b\n', "a"),
    ("K='a'b\n", "a"),
    ('K="a"\tb\n', "a"),
    ('K="a" M="b"\n', "a"),
    ('M="b" K="a"\n', "a"),
    ('K="a" K="b"\n', "b"),
    ('K="a" M\n', "a"),
    ("K='a' export M=1\n", "a"),
    ('M="1" K="${M}x"\n', "1x"),
    ('M=1\nK="${M}x" # note\n', "1x"),
    ("M=1\nK='${M}x' # note\n", "${M}x"),
    # Single quotes: a backslash keeps a quote open, and nothing else is an
    # escape.
    ("K='a\\'b' # note\n", "a'b"),
    ("K='\\''\n", "'"),
    ("K='a\\\\'\n", "a\\\\"),
    ("K='a\\nb'\n", "a\\nb"),
    ("K='a\\\"b'\n", 'a\\"b'),
    ("A='a\\'\nK=v'\n", None),
    # Unquoted values are as they were.
    ("K=a # note\n", "a"),
    ('K=a"b" # note\n', 'a"b"'),
    # A colon ends a key as an equals sign does: whichever comes first.
    ("K:a\n", "a"),
    ("K: a\n", "a"),
    ("K : a\n", "a"),
    ("K :a\n", "a"),
    ("K:\ta\n", "a"),
    ("K:\n", ""),
    ("K: a=b\n", "a=b"),
    ("K=a:b\n", "a:b"),
    ("K: a: b\n", "a: b"),
    ("K:=a\n", "=a"),
    ("K=:a\n", ":a"),
    ("export K: a\n", "a"),
    ('K: "a" # note\n', "a"),
    ("K: 'a'\n", "a"),
    ("K:a # note\n", "a"),
    ("K : a # note\n", "a"),
    ("K:a\nK=b\n", "b"),
    ("K=b\nK:a\n", "a"),
    ("K.x: a\nK=b\n", "b"),
)


def _id(form: tuple[str, str | None]) -> str:
    return form[0].encode("unicode_escape").decode()


@pytest.mark.parametrize("form", FORMS, ids=_id)
def test_a_line_gives_the_value_compose_reads(form: tuple[str, str | None]) -> None:
    text, expected = form

    assert parse_env(text, {"K"}).values.get("K") == expected


_PROBE = (
    "services:\n  web:\n    image: nginx:1.27\n"
    '    environment:\n      V: "<${K-UNSET}>"\n'
)


@needs_compose
@pytest.mark.parametrize("form", FORMS, ids=_id)
def test_compose_still_reads_the_line_that_way(
    form: tuple[str, str | None], tmp_path: Path
) -> None:
    text, expected = form
    (tmp_path / "compose.yml").write_text(_PROBE, encoding="utf-8")
    (tmp_path / ".env").write_bytes(text.encode("utf-8"))

    result = _compose([], tmp_path)

    assert result.returncode == 0, result.stderr
    shipped = json.loads(result.stdout)["services"]["web"]["environment"]["V"]
    # `config` writes a literal dollar back as two, so its output round-trips.
    shipped = shipped.replace("$$", "$")
    assert shipped == ("<UNSET>" if expected is None else f"<{expected}>")


# What Compose refuses outright. Nothing deploys, so there is nothing to
# miss; these are here so a change in Compose is noticed.
REFUSED = (
    'K="a" "b"\n',
    'K="a\n',
    "A='a\\'\nK=v\n",
    "K='a\\\\'b'\n",
    'A="a\\"\nK=v\n',
)


@needs_compose
@pytest.mark.parametrize(
    "text", REFUSED, ids=lambda t: t.encode("unicode_escape").decode()
)
def test_compose_still_refuses_these(text: str, tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_PROBE, encoding="utf-8")
    (tmp_path / ".env").write_bytes(text.encode("utf-8"))

    assert _compose([], tmp_path).returncode != 0


@pytest.mark.parametrize(
    "text", REFUSED, ids=lambda t: t.encode("unicode_escape").decode()
)
def test_a_file_compose_refuses_is_still_read_without_error(text: str) -> None:
    """compose-lint skips what it cannot read as an entry; it does not stop."""
    parse_env(text, {"K"})


# --- the case that was reported -----------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'PRIV="true" # set for the build host\n',
        "PRIV='true' # set for the build host\n",
        "PRIV: true\n",
        'export PRIV="true" # note\n',
    ],
)
def test_a_commented_or_colon_value_is_graded(
    line: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "compose.yml").write_text(_service(), encoding="utf-8")
    (tmp_path / ".env").write_text(line, encoding="utf-8")

    assert _reports_privileged((), tmp_path, monkeypatch, capsys) is True


def test_the_banner_names_both_when_a_file_of_the_list_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "sub").mkdir()
    (tmp_path / ".env").write_text("COMPOSE_FILE=sub/base.yml:compose.yml\nPRIV=true\n")
    (tmp_path / "sub" / ".env").write_text("OTHER=1\n")
    (tmp_path / "sub" / "base.yml").write_text(_service())
    (tmp_path / "compose.yml").write_text(_service("other", "false"))
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit):
        cli.main(["check", "compose.yml"])
    out = capsys.readouterr().out

    banner = next(line for line in out.splitlines() if line.startswith("files:"))
    assert os.path.join("sub", ".env") in banner
    assert "CL-0002" in out
