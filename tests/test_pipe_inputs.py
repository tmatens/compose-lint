"""A named pipe where Compose finds a file is said, not read as no file.

Compose finds three files on its own: the project's ``.env``, an included
project's ``.env``, and ``compose.override.yml``. When one of them is a named
pipe, or a link to one, Compose opens it and deploys what it reads (measured
on 5.5.0 and 5.8.1). compose-lint reads regular files only, because reading a
pipe consumes it and can block forever, and it treated the pipe as an absent
file: a ``privileged: true`` supplied through it deployed, and the run passed
with nothing said.

Reporting it as a coverage gap turns a run that passed into one that exits 2,
so it is announced first (ADR-036): an ``unread_input`` warning in 1.9.1 and
1.10.0 that changes no exit code, a gap in 1.11.0.

The last test asks Compose itself, where one is installed, and holds the
rule that found this: if Compose uses a file, compose-lint grades it or says
it did not.
"""

from __future__ import annotations

import errno
import json
import os
import subprocess
import threading
import time
from typing import TYPE_CHECKING

import pytest

from compose_lint import cli
from compose_lint.models import ENFORCED_IN
from tests.oracle_harness import compose_argv, oracle_version

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

pytestmark = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")

USES_PRIV = "services:\n  web:\n    image: nginx:1.27\n    privileged: ${PRIV:-false}\n"
PLAIN = "services:\n  web:\n    image: nginx:1.27\n"
OVERRIDE = "services:\n  web:\n    privileged: true\n"
INCLUDED = "services:\n  db:\n    image: postgres:17\n    privileged: ${PRIV:-false}\n"

# role -> (files, the path Compose finds on its own, what a usable one holds)
ROLES: dict[str, tuple[dict[str, str], str, str]] = {
    "project-env": ({"compose.yml": USES_PRIV}, ".env", "PRIV=true\n"),
    "override": ({"compose.yml": PLAIN}, "compose.override.yml", OVERRIDE),
    "included-env": (
        {
            "compose.yml": "include:\n  - sub/compose.yml\n" + PLAIN,
            "sub/compose.yml": INCLUDED,
        },
        "sub/.env",
        "PRIV=true\n",
    ),
}
SAYS = "it is a named pipe, which compose-lint does not read"


def _build(root: Path, role: str, condition: str) -> Path | None:
    """Write ``role``'s project with its file in ``condition``; return any pipe."""
    files, target, good = ROLES[role]
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    path = root / target
    if condition == "pipe":
        os.mkfifo(path)
        return path
    if condition == "link-to-pipe":
        pipe = path.with_name("a-pipe")
        os.mkfifo(pipe)
        path.symlink_to(pipe.name)
        return pipe
    if condition == "regular":
        path.write_text(good, encoding="utf-8")
    elif condition == "dangling-link":
        path.symlink_to("not-there")
    elif condition == "link-to-dev-null":
        path.symlink_to("/dev/null")
    elif condition == "directory":
        path.mkdir()
    return None


def _lint(
    argv: list[str],
    cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("NO_COLOR", "1")
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    captured = capsys.readouterr()
    code = raised.value.code
    assert isinstance(code, int)
    return code, captured.out, captured.err


@pytest.mark.parametrize("condition", ["pipe", "link-to-pipe"])
@pytest.mark.parametrize("role", sorted(ROLES))
def test_a_pipe_is_announced_and_changes_no_exit_code(
    role: str,
    condition: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(tmp_path, role, condition)
    name = ROLES[role][1]

    code, _out, err = _lint([], tmp_path, monkeypatch, capsys)

    # The runway release: what exited 0 still does.
    assert code == 0, err
    warning = next(line for line in err.splitlines() if SAYS in line)
    assert warning.startswith("Warning: ")
    assert name in warning
    assert f"compose-lint {ENFORCED_IN} reports this as a coverage gap" in warning


@pytest.mark.parametrize("role", sorted(ROLES))
def test_it_reaches_json_as_unread_input_and_not_as_an_error(
    role: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(tmp_path, role, "pipe")

    code, out, _err = _lint(["--format", "json"], tmp_path, monkeypatch, capsys)

    log = json.loads(out)
    assert code == 0
    assert log["errors"] == []
    assert [w["kind"] for w in log["warnings"] if SAYS in w["message"]] == [
        "unread_input"
    ]


def test_the_flag_that_accepts_a_gap_has_nothing_to_accept_yet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(tmp_path, "project-env", "pipe")

    code, _out, err = _lint(["--allow-partial-coverage"], tmp_path, monkeypatch, capsys)

    assert code == 0
    assert SAYS in err


def test_sarif_records_a_warning_and_a_successful_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(tmp_path, "override", "pipe")

    code, out, _err = _lint(["--format", "sarif"], tmp_path, monkeypatch, capsys)

    invocation = json.loads(out)["runs"][0]["invocations"][0]
    assert code == 0
    assert invocation["executionSuccessful"] is True
    notes = invocation.get("toolExecutionNotifications", [])
    assert [n["level"] for n in notes if SAYS in n["message"]["text"]] == ["warning"]


@pytest.mark.parametrize("command", ["fix", "init"])
def test_fix_and_init_say_it_too(
    command: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(tmp_path, "project-env", "pipe")
    argv = [command] if command == "fix" else [command, "compose.yml"]

    code, _out, err = _lint(argv, tmp_path, monkeypatch, capsys)

    assert code == 0, err
    assert SAYS in err


def test_no_env_reads_no_env_file_and_says_nothing_about_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(tmp_path, "project-env", "pipe")

    code, _out, err = _lint(["--no-env"], tmp_path, monkeypatch, capsys)

    assert code == 0
    assert SAYS not in err


def test_dash_f_does_not_merge_an_override_so_a_pipe_is_not_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _build(tmp_path, "override", "pipe")

    code, _out, err = _lint(["-f", "compose.yml"], tmp_path, monkeypatch, capsys)

    assert code == 0
    assert SAYS not in err


@pytest.mark.parametrize(
    "condition", ["absent", "regular", "dangling-link", "link-to-dev-null", "directory"]
)
@pytest.mark.parametrize("role", ["project-env", "included-env"])
def test_what_is_not_a_pipe_is_not_announced(
    role: str,
    condition: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _build(tmp_path, role, condition)

    _code, _out, err = _lint([], tmp_path, monkeypatch, capsys)

    assert SAYS not in err


# --- what Compose does ---------------------------------------------------------


def _compose_reads_pipes() -> bool:
    version = oracle_version()
    if version is None:
        return False
    try:
        major, minor = (int(part) for part in version.lstrip("v").split(".")[:2])
    except ValueError:
        return False
    return (major, minor) >= (5, 5)


@pytest.fixture
def feeder() -> Iterator[list[tuple[Path, str]]]:
    """Write to each registered pipe whenever something opens it to read."""
    pipes: list[tuple[Path, str]] = []
    stop = threading.Event()

    def feed() -> None:
        while not stop.is_set():
            for pipe, content in pipes:
                try:
                    fd = os.open(pipe, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as exc:
                    if exc.errno != errno.ENXIO:  # ENXIO: nobody is reading
                        return
                    continue
                os.write(fd, content.encode())
                os.close(fd)
            time.sleep(0.02)

    thread = threading.Thread(target=feed, daemon=True)
    thread.start()
    yield pipes
    stop.set()
    thread.join(timeout=5)


# What Compose 5.5.0 and 5.8.1 do with each. A change here is a change in
# Compose, and the place to look again at what compose-lint does.
COMPOSE_USES = {"regular", "pipe", "link-to-pipe"}
COMPOSE_IGNORES = {"absent", "dangling-link", "link-to-dev-null"}


@pytest.mark.skipif(
    not _compose_reads_pipes(), reason="needs Compose 5.5 or later to compare with"
)
@pytest.mark.parametrize("condition", sorted(COMPOSE_USES | COMPOSE_IGNORES))
@pytest.mark.parametrize("role", sorted(ROLES))
def test_what_compose_uses_is_graded_or_said(
    role: str,
    condition: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    feeder: list[tuple[Path, str]],
) -> None:
    pipe = _build(tmp_path, role, condition)
    if pipe is not None:
        feeder.append((pipe, ROLES[role][2]))
    env = {"PATH": os.environ.get("PATH", "")}
    compose = subprocess.run(
        [*compose_argv(env), "config"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert compose.returncode == 0, compose.stderr
    uses = "privileged: true" in compose.stdout
    assert uses == (condition in COMPOSE_USES), (
        f"Compose {'uses' if uses else 'ignores'} a {condition} here, which is "
        "not what was measured; look again at what compose-lint does with it"
    )

    code, out, err = _lint([], tmp_path, monkeypatch, capsys)

    graded = "CL-0002" in out
    said = ROLES[role][1] in "\n".join(
        line for line in err.splitlines() if line.startswith(("Warning:", "Error:"))
    )
    if uses:
        # The rule that found the silent pass: what deploys is graded, or the
        # run says it could not see it.
        assert graded or said, f"exit {code}, nothing graded or said:\n{err}"
    else:
        assert not graded


# --- the runway ----------------------------------------------------------------


def _release(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".")[:3])


def test_the_announcement_ships_before_the_release_that_enforces_it() -> None:
    # ADR-036: one release carries the warning, the next MINOR enforces it.
    # This fails when the version is bumped to the release the warning names,
    # which is the moment to check that the wait happened.
    from compose_lint import __version__

    assert _release(__version__) < _release(ENFORCED_IN), (
        f"This is {__version__}, and warnings in it say {ENFORCED_IN} "
        "enforces them (compose_lint.models.ENFORCED_IN): a named pipe "
        "becomes a coverage gap, and a config link that cannot be followed "
        "becomes a config error.\n"
        f"  * If a release older than {ENFORCED_IN} shipped the warning, "
        "enforce both now: remove the AnnouncedGap wrappers and add the "
        "entries to the list in docs/compatibility.md, raise ConfigError "
        "for the config link, and delete this test.\n"
        f"  * If none did, {ENFORCED_IN} is the release that announces. Move "
        "ENFORCED_IN to the MINOR after it."
    )
