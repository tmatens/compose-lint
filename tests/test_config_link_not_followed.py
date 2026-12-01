"""A config that is a link leading nowhere is said, not read as no config.

A ``.compose-lint.yml`` that is a symbolic link to itself, to a loop, or to
a missing target answers "nothing is there" to a check that follows links.
The run reported ``config: none`` and applied none of the suppressions or
severities in the file someone committed, with nothing saying so (#1399). A
config that is a directory, or cannot be opened, has always been an error.

Making this one an error turns a run that passed into one that exits 2, so
it is announced first: a warning in 1.9.1 and 1.10.0, an error in 1.11.0
(``docs/RELEASING.md``). ``--strict-config`` already makes it one.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest

from compose_lint import cli
from compose_lint.models import ENFORCED_IN

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")

COMPOSE = "services:\n  web:\n    image: nginx\n"
SUPPRESS = "rules:\n  CL-0004:\n    enabled: false\n"
SAYS = "is a symbolic link that cannot be followed"


def _loop(path: Path) -> None:
    path.symlink_to(path.name)


def _two_link_loop(path: Path) -> None:
    other = path.with_name(path.name + ".b")
    path.symlink_to(other.name)
    other.symlink_to(path.name)


def _dangling(path: Path) -> None:
    path.symlink_to("not-there.yml")


def _run(
    argv: list[str],
    cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str]:
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("NO_COLOR", "1")
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    captured = capsys.readouterr()
    code = raised.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


@pytest.mark.parametrize("name", [".compose-lint.yml", ".compose-lint.yaml"])
@pytest.mark.parametrize("make", [_loop, _two_link_loop, _dangling])
def test_it_warns_and_names_the_link(
    name: str,
    make: object,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    make(tmp_path / name)  # type: ignore[operator]

    code, output = _run([], tmp_path, monkeypatch, capsys)

    # Announced, not yet enforced: the exit code is what it was.
    assert code == 0, output
    assert f"Warning: config: {name} {SAYS}" in output
    assert f"compose-lint {ENFORCED_IN} makes this an error" in output
    assert "config: none" in output


def test_strict_config_makes_it_an_error_now(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    _loop(tmp_path / ".compose-lint.yml")

    code, output = _run(["--strict-config"], tmp_path, monkeypatch, capsys)

    assert code == 2
    assert f"Error: config: .compose-lint.yml {SAYS}" in output


def test_the_other_spelling_is_still_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    _loop(tmp_path / ".compose-lint.yml")
    (tmp_path / ".compose-lint.yaml").write_text(SUPPRESS, encoding="utf-8")

    code, output = _run([], tmp_path, monkeypatch, capsys)

    assert code == 0, output
    assert f".compose-lint.yml {SAYS}" in output
    assert "config: .compose-lint.yaml" in output


def test_a_link_beside_the_file_is_said_before_the_run_directory_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR-039: beside the Compose file first, then the run directory. The
    # nearer one is a link that leads nowhere, so the farther one is in
    # force, and the run says why it is not the one a reader would expect.
    app = tmp_path / "app"
    app.mkdir()
    (app / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    _dangling(app / ".compose-lint.yml")
    (tmp_path / ".compose-lint.yml").write_text(SUPPRESS, encoding="utf-8")

    code, output = _run(["app/compose.yml"], tmp_path, monkeypatch, capsys)

    assert code == 0, output
    assert f"config: app/.compose-lint.yml {SAYS}" in output
    assert "·  config: .compose-lint.yml" in output


def test_fix_says_it_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    _loop(tmp_path / ".compose-lint.yml")

    code, output = _run(["fix"], tmp_path, monkeypatch, capsys)

    assert code == 0, output
    assert SAYS in output


@pytest.mark.parametrize("present", [True, False])
def test_an_ordinary_run_says_nothing(
    present: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    if present:
        (tmp_path / ".compose-lint.yml").write_text(SUPPRESS, encoding="utf-8")

    _code, output = _run([], tmp_path, monkeypatch, capsys)

    assert SAYS not in output


def test_a_link_that_can_be_followed_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    (tmp_path / "policy.yml").write_text(SUPPRESS, encoding="utf-8")
    (tmp_path / ".compose-lint.yml").symlink_to("policy.yml")

    _code, output = _run([], tmp_path, monkeypatch, capsys)

    assert SAYS not in output
    assert "config: .compose-lint.yml" in output


def test_a_named_config_was_already_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(COMPOSE, encoding="utf-8")
    _loop(tmp_path / "ci.yml")

    code, output = _run(
        ["--config", "ci.yml", "compose.yml"], tmp_path, monkeypatch, capsys
    )

    assert code == 2
    assert SAYS not in output
