"""A path that cannot be examined is reported, never a traceback.

``Path.is_file()``, ``.exists()`` and ``.is_symlink()`` answer ``False`` for a
missing path and raise for most other failures. Used as a plain yes or no, a
directory the process may not search, a name longer than the filesystem
takes, or a NUL byte written in a Compose file ended the run in the
internal-error handler: a traceback and "This is a bug in compose-lint;
please report it". The commonest way in was the Docker image, which runs as
UID 65532 against a project directory with mode 700.

Thirty-four runs did that at eight call sites. Each is a row below, with the
exit code it has now. ``compose_lint._safe_read.status`` is where a path's
status is asked for, and ``tests/test_path_status_guard.py`` keeps the raw
calls from coming back.
"""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from compose_lint import cli
from compose_lint._safe_read import (
    UnsafeFileError,
    UnusablePathError,
    containment_root,
    exists,
    is_dir,
    is_file,
    is_symlink,
    read_text_bounded,
    resolved,
    status,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.skipif(
    os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX modes that bind the user running the tests",
)


def _getcwd_needs_search() -> bool:
    """Whether ``os.getcwd()`` fails in a directory that may not be searched.

    It does on macOS and does not on Linux, where the kernel answers from
    what it already holds. Where it fails, a run in such a directory stops at
    the working directory, before any of the sites below is reached.
    """
    if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    here = os.getcwd()
    probe = tempfile.mkdtemp()
    try:
        os.chdir(probe)
        os.chmod(probe, 0o000)
        try:
            os.getcwd()
        except OSError:
            return True
        return False
    finally:
        os.chmod(probe, stat.S_IRWXU)
        os.chdir(here)
        os.rmdir(probe)


GETCWD_NEEDS_SEARCH = _getcwd_needs_search()
_needs_getcwd_without_search = pytest.mark.skipif(
    GETCWD_NEEDS_SEARCH,
    reason="here a run in an unsearchable directory stops at os.getcwd()",
)

BASE = "services:\n  web:\n    image: nginx\n"
LONG = "a" * 300
INCLUDED = "services:\n  x:\n    image: a\n"
EXTENDS = "services:\n  web:\n    extends:\n      file: {}\n      service: b\n"

# One directory, ``L``, made unsearchable after the files are written.
LOCKED = {"compose.yml": BASE, "L/compose.yml": BASE}


def _env_file(path: str) -> str:
    return f"{BASE}    env_file: {path}\n"


# (id, files, mode changes as (relative path, mode), cwd, argv, exit code)
Scenario = tuple[
    str, dict[str, str], tuple[tuple[str, int], ...], str, tuple[str, ...], int
]
_HERE = ((".", 0o000),)
_L = (("L", 0o000),)
_ONE = {"compose.yml": BASE}

SCENARIOS: list[Scenario] = [
    # --- a directory the process may not search ------------------------------
    ("cwd-discover", _ONE, _HERE, ".", (), 2),
    ("cwd-discover-fix", _ONE, _HERE, ".", ("fix",), 2),
    ("cwd-discover-no-env", _ONE, _HERE, ".", ("--no-env",), 2),
    ("cwd-listable-only", _ONE, ((".", 0o444),), ".", (), 2),
    ("cwd-named", _ONE, _HERE, ".", ("compose.yml",), 2),
    ("cwd-init", _ONE, _HERE, ".", ("init", "compose.yml"), 2),
    ("named", LOCKED, _L, ".", ("L/compose.yml",), 2),
    ("dash-f", LOCKED, _L, ".", ("-f", "L/compose.yml"), 2),
    ("dash-f-second", LOCKED, _L, ".", ("-f", "compose.yml", "-f", "L/compose.yml"), 2),
    ("fix", LOCKED, _L, ".", ("fix", "L/compose.yml"), 2),
    ("fix-apply", LOCKED, _L, ".", ("fix", "--apply", "L/compose.yml"), 2),
    ("init", LOCKED, _L, ".", ("init", "L/compose.yml"), 2),
    ("config", LOCKED, _L, ".", ("--config", "L/c.yml", "compose.yml"), 2),
    ("fix-config", LOCKED, _L, ".", ("fix", "--config", "L/c.yml", "compose.yml"), 2),
    ("init-output", LOCKED, _L, ".", ("init", "compose.yml", "-o", "L/c.yml"), 2),
    (
        "init-force-output",
        LOCKED,
        _L,
        ".",
        ("init", "compose.yml", "--force", "-o", "L/c.yml"),
        2,
    ),
    (
        "env-file",
        {"compose.yml": _env_file("L/x.env"), "L/x.env": "A=1\n"},
        _L,
        ".",
        (),
        0,
    ),
    ("parent-of-cwd", {"L/sub/compose.yml": BASE}, _L, "L/sub", (), 0),
    (
        "parent-of-cwd-fix",
        {"L/sub/compose.yml": BASE},
        _L,
        "L/sub",
        ("fix", "--apply"),
        2,
    ),
    (
        "parent-of-cwd-init",
        {"L/sub/compose.yml": BASE},
        _L,
        "L/sub",
        ("init", "compose.yml"),
        2,
    ),
    # --- a name longer than the filesystem takes ------------------------------
    ("long-named", _ONE, (), ".", (f"{LONG}.yml",), 2),
    ("long-dash-f", _ONE, (), ".", ("-f", f"{LONG}.yml"), 2),
    ("long-fix", _ONE, (), ".", ("fix", f"{LONG}.yml"), 2),
    ("long-init", _ONE, (), ".", ("init", f"{LONG}.yml"), 2),
    ("long-config", _ONE, (), ".", ("--config", f"{LONG}.yml", "compose.yml"), 2),
    (
        "long-fix-config",
        _ONE,
        (),
        ".",
        ("fix", "--config", f"{LONG}.yml", "compose.yml"),
        2,
    ),
    (
        "long-init-output",
        _ONE,
        (),
        ".",
        ("init", "compose.yml", "-o", f"{LONG}.yml"),
        2,
    ),
    ("long-env-file", {"compose.yml": _env_file(f"{LONG}.env")}, (), ".", (), 0),
    ("long-path", _ONE, (), ".", ("/".join(["d" * 200] * 30) + "/c.yml",), 2),
    # --- a NUL byte written in the Compose file -------------------------------
    (
        "nul-include",
        {"compose.yml": f'include:\n  - "a\\0b.yml"\n{BASE}'},
        (),
        ".",
        (),
        2,
    ),
    ("nul-extends", {"compose.yml": EXTENDS.format('"a\\0b.yml"')}, (), ".", (), 2),
    ("nul-env-file", {"compose.yml": _env_file('"a\\0b.env"')}, (), ".", (), 0),
    (
        "nul-include-fix",
        {"compose.yml": f'include:\n  - "a\\0b.yml"\n{BASE}'},
        (),
        ".",
        ("fix",),
        0,
    ),
    # --- the same conditions where they were already handled ------------------
    (
        "include",
        {"compose.yml": f"include:\n  - L/inc.yml\n{BASE}", "L/inc.yml": INCLUDED},
        _L,
        ".",
        (),
        2,
    ),
    (
        "extends",
        {"compose.yml": EXTENDS.format("L/b.yml"), "L/b.yml": INCLUDED},
        _L,
        ".",
        (),
        2,
    ),
    (
        "output",
        LOCKED,
        _L,
        ".",
        ("--format", "json", "-o", "L/out.json", "compose.yml"),
        2,
    ),
]


@pytest.fixture
def project(tmp_path: Path) -> Iterator[Path]:
    """An empty project directory whose modes are restored for cleanup."""
    root = tmp_path / "project"
    root.mkdir()
    yield root
    for current, _dirs, _files in os.walk(root, onerror=lambda _exc: None):
        os.chmod(current, stat.S_IRWXU)
    for current, dirs, _files in os.walk(root):
        for name in dirs:
            os.chmod(os.path.join(current, name), stat.S_IRWXU)


def _build(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _run(
    root: Path,
    cwd: str,
    modes: tuple[tuple[str, int], ...],
    argv: tuple[str, ...],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str]:
    """Run the CLI in ``cwd`` after the mode changes; return (exit code, output)."""
    monkeypatch.chdir(root / cwd)
    monkeypatch.setenv("NO_COLOR", "1")
    for relative, mode in modes:
        os.chmod(root / relative, mode)
    try:
        with pytest.raises(SystemExit) as raised:
            cli.main(list(argv))
    finally:
        for relative, _mode in modes:
            os.chmod(root / relative, stat.S_IRWXU)
    captured = capsys.readouterr()
    code = raised.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


@pytest.mark.parametrize(
    ("files", "modes", "cwd", "argv", "expected"),
    [pytest.param(*row[1:], id=row[0]) for row in SCENARIOS],
)
def test_an_unusable_path_is_reported_without_a_traceback(
    files: dict[str, str],
    modes: tuple[tuple[str, int], ...],
    cwd: str,
    argv: tuple[str, ...],
    expected: int,
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(project, files)

    code, output = _run(project, cwd, modes, argv, monkeypatch, capsys)

    assert "internal error" not in output, output
    assert "Traceback" not in output, output
    assert "This is a bug in compose-lint" not in output, output
    closes_cwd = any(Path(cwd).is_relative_to(target) for target, _mode in modes)
    if GETCWD_NEEDS_SEARCH and closes_cwd:
        # macOS: the working directory itself cannot be named, so the run
        # stops there, with its own message.
        assert code == 2, output
        assert "working directory could not be read" in output
    else:
        assert code == expected, output


def test_the_scenarios_cover_every_way_in() -> None:
    # Guards the table: a row lost in an edit would pass every test above.
    ids = {row[0] for row in SCENARIOS}
    assert len(ids) == len(SCENARIOS) >= 36
    assert {"cwd-discover", "long-named", "nul-include", "parent-of-cwd"} <= ids


# --- what each run says -------------------------------------------------------


@_needs_getcwd_without_search
def test_an_unsearchable_directory_is_named_once_with_its_own_remedy(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The Docker case: mode 700 mounted into an image that runs as another
    # user. One line about the directory, not one about a `.env` nobody
    # wrote, and not the advice about links the other empty runs get.
    _build(project, _ONE)

    code, output = _run(project, ".", _HERE, (), monkeypatch, capsys)

    assert code == 2
    assert ".: could not be searched for a Compose file (Permission denied)" in output
    assert "may read and search it" in output
    assert output.count("Error:") == 1, output
    assert ".env" not in output
    assert "links to" not in output


def test_a_file_that_cannot_be_examined_is_reported_as_that_file(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # One line, about the file that was named. Its `.env`, its override and
    # the config beside it sit behind the same directory and say nothing.
    _build(project, LOCKED)

    code, output = _run(project, ".", _L, ("L/compose.yml",), monkeypatch, capsys)

    assert code == 2
    assert "L/compose.yml: Cannot read file" in output
    assert ".env" not in output
    assert ".compose-lint" not in output
    assert "override" not in output


def test_the_rest_of_a_batch_is_still_linted(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, LOCKED)

    code, output = _run(
        project, ".", _L, ("compose.yml", "L/compose.yml"), monkeypatch, capsys
    )

    assert code == 2
    assert "L/compose.yml: Cannot read file" in output
    assert "CL-0004" in output  # the readable file was graded


def test_a_config_that_cannot_be_examined_is_a_config_error(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, LOCKED)
    argv = ("--config", "L/c.yml", "compose.yml")

    code, output = _run(project, ".", _L, argv, monkeypatch, capsys)

    assert code == 2
    assert "Cannot read config file: L/c.yml: Permission denied" in output


@_needs_getcwd_without_search
def test_a_config_that_cannot_be_looked_for_is_not_treated_as_absent(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # No config and a config nobody could look for are different answers: the
    # second may hold suppressions and severities this run would not apply.
    _build(project, _ONE)

    for argv in (("compose.yml",), ("fix", "compose.yml")):
        code, output = _run(project, ".", _HERE, argv, monkeypatch, capsys)
        assert code == 2, output
        assert "Cannot tell whether there is a config file" in output


@_needs_getcwd_without_search
def test_json_carries_the_error(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, _ONE)

    code, output = _run(project, ".", _HERE, ("--format", "json"), monkeypatch, capsys)

    assert code == 2
    # A run that could not start, not part of a stack left ungraded: the
    # list of coverage-gap conditions is closed (ADR-036), and this is not
    # on it.
    assert '"kind": "run"' in output
    assert '"kind": "coverage_gap"' not in output
    assert "could not be searched for a Compose file" in output
    assert "internal error" not in output


def test_a_nul_byte_in_an_include_is_a_gap(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, {"compose.yml": f'include:\n  - "a\\0b.yml"\n{BASE}'})

    code, output = _run(project, ".", (), (), monkeypatch, capsys)

    assert code == 2
    assert "contains a NUL byte" in output


def test_init_says_nothing_was_written(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, LOCKED)
    argv = ("init", "compose.yml", "-o", "L/c.yml")

    code, output = _run(project, ".", _L, argv, monkeypatch, capsys)

    assert code == 2
    assert "L/c.yml: Permission denied; no config written" in output


# --- the helper ---------------------------------------------------------------


def test_status_tells_missing_from_unusable(project: Path) -> None:
    locked = project / "L"
    locked.mkdir()
    (locked / "there").write_text("x", encoding="utf-8")

    assert status(project / "absent") is None
    assert status(project / "L" / "there" / "under-a-file") is None  # ENOTDIR
    assert status(project / "a\0b") is None  # no file has such a name
    assert status(locked / "there") is not None

    locked.chmod(0o000)
    with pytest.raises(UnusablePathError) as raised:
        status(locked / "there")
    assert raised.value.reason == "Permission denied"
    assert raised.value.path == str(locked / "there")
    assert raised.value.strerror == "Permission denied"
    assert str(raised.value) == f"{locked / 'there'}: Permission denied"
    # Missing and unusable are not told apart by what is there.
    with pytest.raises(UnusablePathError):
        status(locked / "absent")
    with pytest.raises(UnusablePathError, match="File name too long"):
        status(project / LONG)


def test_a_link_loop_answers_as_pathlib_does(project: Path) -> None:
    loop = project / "loop"
    loop.symlink_to(loop)

    assert status(loop) is None
    assert is_symlink(loop)
    assert not is_file(loop)
    assert not exists(loop)


def test_the_yes_or_no_helpers(project: Path) -> None:
    (project / "d").mkdir()
    file = project / "d" / "f"
    file.write_text("x", encoding="utf-8")
    link = project / "link"
    link.symlink_to(file)

    assert exists(file)
    assert is_file(file)
    assert not is_dir(file)
    assert is_dir(project / "d")
    assert not is_file(project / "d")
    assert not is_symlink(file)
    assert is_symlink(link)
    assert is_file(link)  # links are followed
    assert not exists(project / "absent")
    assert not is_file(project / "absent")


def test_each_caller_says_what_unusable_means(project: Path) -> None:
    locked = project / "L"
    locked.mkdir()
    locked.chmod(0o000)
    inside = locked / "f"

    for ask in (exists, is_file, is_dir, is_symlink):
        with pytest.raises(UnusablePathError):
            ask(inside)
        assert ask(inside, unusable=True) is True
        assert ask(inside, unusable=False) is False


def test_resolving_a_nul_byte_is_an_oserror() -> None:
    # `Path.resolve()` raises ValueError for it, which no OSError handler sees.
    with pytest.raises(UnusablePathError, match="NUL byte"):
        resolved(Path("a\0b"))


def test_reading_a_nul_byte_is_refused() -> None:
    with pytest.raises(UnsafeFileError, match="NUL byte"):
        read_text_bounded(Path("a\0b"))


def test_an_unsearchable_parent_does_not_widen_the_root(project: Path) -> None:
    # The repository above cannot be established, so the walk stops there and
    # falls back to the narrower answers, never past it to an outer `.git`.
    (project / ".git").mkdir()
    inner = project / "L" / "sub"
    inner.mkdir(parents=True)
    (project / "L").chmod(0o000)

    assert containment_root(inner) != project


# --- one path's status failing on its own -------------------------------------
#
# A directory that may not be searched fails everything in it at once, and the
# file that was named reports it. These are the sites behind that: a single
# status call failing while its neighbours answer, as an I/O error does.


def _fail_status_of(monkeypatch: pytest.MonkeyPatch, *targets: str) -> None:
    """Make ``os.stat`` fail with EIO for these paths, by spelling or by name."""
    real = os.stat

    def failing(path: object, *args: object, **kwargs: object) -> os.stat_result:
        spelled = os.fspath(path)  # type: ignore[call-overload]
        if spelled in targets or os.path.basename(spelled) in targets:
            raise OSError(errno.EIO, "Input/output error")
        return real(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", failing)


def _main(
    argv: tuple[str, ...],
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str]:
    return _run(root, ".", (), argv, monkeypatch, capsys)


def test_a_dotenv_that_cannot_be_looked_for_is_a_gap(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Not the same as no `.env`: Compose may read values this run never saw.
    _build(project, _ONE)
    _fail_status_of(monkeypatch, ".env")

    code, output = _main(("compose.yml",), project, monkeypatch, capsys)

    assert code == 2
    assert ".env: not read because it could not be examined" in output
    assert "Input/output error" in output
    assert "internal error" not in output


def test_an_override_that_cannot_be_looked_for_ends_the_run(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Not absent: merging without it would grade a stack Compose may not
    # build. An error, as an override that cannot be read is at the load.
    _build(project, _ONE)
    _fail_status_of(monkeypatch, "compose.override.yml")

    code, output = _main(("compose.yml",), project, monkeypatch, capsys)

    assert code == 2
    assert "compose.override.yml: could not be examined (Input/output error)" in (
        output
    )
    assert "internal error" not in output


def test_dash_f_does_not_need_the_override(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # `-f` never merges an override; it only notes one. Advice, so no gap.
    _build(project, _ONE)
    _fail_status_of(monkeypatch, "compose.override.yml")

    code, output = _main(("-f", "compose.yml"), project, monkeypatch, capsys)

    assert code == 0, output
    assert "internal error" not in output


def test_init_does_not_write_where_it_cannot_look(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(project, {"app/compose.yml": BASE})
    _fail_status_of(monkeypatch, "app/.compose-lint.yml")

    code, output = _main(("init", "app/compose.yml"), project, monkeypatch, capsys)

    assert code == 2
    assert "app/.compose-lint.yml: Input/output error; no config written" in output
    assert not (project / "app" / ".compose-lint.yml").exists()


def test_init_writes_without_its_note_about_the_run_directory(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The note about a shadowed config is advice. Not being able to look for
    # the run directory's config does not stop the write beside the file.
    _build(project, {"app/compose.yml": BASE})
    _fail_status_of(monkeypatch, ".compose-lint.yml")
    monkeypatch.setattr(
        cli, "_init_default_output", lambda group: Path("app") / "baseline.yml"
    )

    code, output = _main(("init", "app/compose.yml"), project, monkeypatch, capsys)

    assert code == 0, output
    assert "wrote app/baseline.yml" in output


def test_a_site_with_no_answer_of_its_own_still_reports_plainly(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The backstop in `main`, for a call nobody wrapped: a condition of the
    # machine is an error about a path, never a bug to report.
    _build(project, _ONE)

    def unusable(_args: object) -> None:
        raise UnusablePathError("some/path", "Input/output error")

    monkeypatch.setattr(cli, "_dispatch", unusable)

    for argv in (("compose.yml",), ("--format", "json", "compose.yml")):
        code, output = _main(argv, project, monkeypatch, capsys)
        assert code == 2
        assert "some/path: could not be examined (Input/output error)" in output
        assert "internal error" not in output


# --- the working directory itself ---------------------------------------------


def test_a_working_directory_that_cannot_be_named_is_one_error(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # What macOS does in a directory that may not be searched, made to
    # happen anywhere. Every relative path is resolved from the working
    # directory, so this was a traceback from whichever call asked first.
    _build(project, _ONE)
    monkeypatch.chdir(project)

    def denied() -> str:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "getcwd", denied)

    for argv in (
        ["compose.yml"],
        ["--format", "json", "compose.yml"],
        ["fix", "compose.yml"],
        ["init", "compose.yml"],
        [],
    ):
        with pytest.raises(SystemExit) as raised:
            cli.main(argv)
        output = "".join(capsys.readouterr())
        assert raised.value.code == 2, output
        assert "working directory could not be read (Permission denied)" in output
        assert "internal error" not in output
        assert "Traceback" not in output


def test_a_working_directory_removed_under_the_run_is_one_error(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    gone = project / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()

    with pytest.raises(SystemExit) as raised:
        cli.main([])
    output = "".join(capsys.readouterr())

    assert raised.value.code == 2, output
    assert "working directory could not be read" in output
    assert "internal error" not in output


def test_the_config_is_looked_for_beside_the_first_file_that_is_linted(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR-039: beside the first Compose file the run lints. A file that
    # cannot be examined is not linted, so the next one's directory is asked.
    _build(
        project,
        {
            "L/compose.yml": BASE,
            "app/compose.yml": BASE,
            "app/.compose-lint.yml": "rules:\n  CL-0004:\n    enabled: false\n",
        },
    )
    argv = ("L/compose.yml", "app/compose.yml")

    code, output = _run(project, ".", _L, argv, monkeypatch, capsys)

    assert code == 2
    assert "L/compose.yml: Cannot read file" in output
    assert "config: app/.compose-lint.yml" in output
