"""`init` with no file named finds the project the way `check` does.

`check` with no argument looks in the working directory for the four standard
names. `init` now looks in the same place, with one difference that follows
from what it produces: it writes one config for one project. Two
standard-named files are two projects to `check`, which grades both, so a
config written from either one would leave `check` reporting the other.
`init` stops there and asks for the file by name.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from compose_lint import cli
from compose_lint._selection import COMPOSE_FILENAMES
from tests._cli_env import cli_env

REPO_ROOT = Path(__file__).resolve().parent.parent


def _service(name: str) -> str:
    return f"services:\n  {name}:\n    image: nginx:latest\n    privileged: true\n"


def _run(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "compose_lint", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1"),
        timeout=120,
    )


def _listing(directory: Path) -> set[str]:
    return {p.name for p in directory.iterdir()}


# --- one file: it is used -----------------------------------------------


@pytest.mark.parametrize("name", COMPOSE_FILENAMES)
def test_the_one_standard_named_file_is_used(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text(_service("web"))

    result = _run(["init"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert (tmp_path / ".compose-lint.yml").is_file()
    assert f"note: no file was named, so init uses {name}" in result.stderr


def test_it_writes_what_naming_the_file_writes(tmp_path: Path) -> None:
    named = tmp_path / "named"
    found = tmp_path / "found"
    for directory in (named, found):
        directory.mkdir()
        (directory / "compose.yml").write_text(_service("web"))

    assert _run(["init", "compose.yml"], named).returncode == 0
    assert _run(["init"], found).returncode == 0

    assert (found / ".compose-lint.yml").read_text() == (
        named / ".compose-lint.yml"
    ).read_text()


def test_check_passes_on_the_baseline_it_wrote(tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))
    (tmp_path / "compose.override.yml").write_text(_service("extra"))

    init = _run(["init"], tmp_path)
    check = _run(["--fail-on", "low"], tmp_path)

    assert init.returncode == 0, init.stderr
    assert "merged compose.override.yml" in init.stderr
    assert check.returncode == 0, check.stdout + check.stderr


def test_the_found_file_can_be_printed(tmp_path: Path) -> None:
    """`init -o -` with no file named: the note is on stderr, not in the config."""
    (tmp_path / "compose.yml").write_text(_service("web"))

    result = _run(["init", "-o", "-"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("# .compose-lint.yml")
    assert "no file was named" not in result.stdout
    assert "init uses compose.yml" in result.stderr
    assert not (tmp_path / ".compose-lint.yml").exists()


def test_a_named_file_is_not_announced_as_found(tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))

    result = _run(["init", "compose.yml"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert "no file was named" not in result.stderr


def test_the_selection_flags_apply(tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))
    (tmp_path / "compose.override.yml").write_text(_service("extra"))

    result = _run(["init", "--no-merge-overrides"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert "extra" not in (tmp_path / ".compose-lint.yml").read_text()


def test_compose_file_in_the_env_selects_the_project(tmp_path: Path) -> None:
    """A `COMPOSE_FILE` list is how `check` finds this project, so `init` too."""
    (tmp_path / "base.yml").write_text(_service("web"))
    (tmp_path / "prod.yml").write_text(_service("extra"))
    # `:` on every platform: the separator belongs to the project, not the host.
    (tmp_path / ".env").write_text("COMPOSE_FILE=base.yml:prod.yml\n")

    init = _run(["init"], tmp_path)
    check = _run(["--fail-on", "low"], tmp_path)

    assert init.returncode == 0, init.stderr
    assert "init uses base.yml" in init.stderr
    assert "extra" in (tmp_path / ".compose-lint.yml").read_text()
    assert check.returncode == 0, check.stdout + check.stderr


def test_the_existing_config_guard_still_applies(tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))
    (tmp_path / ".compose-lint.yml").write_text("rules: {}\n")

    refused = _run(["init"], tmp_path)
    forced = _run(["init", "--force"], tmp_path)

    assert refused.returncode == 2
    assert "already exists" in refused.stderr
    assert forced.returncode == 0, forced.stderr


# --- more than one: an error that names them ----------------------------


@pytest.mark.parametrize(
    "names",
    [
        ("compose.yaml", "docker-compose.yml"),
        ("compose.yml", "compose.yaml"),
        ("docker-compose.yml", "docker-compose.yaml"),
        tuple(COMPOSE_FILENAMES),
    ],
)
def test_two_or_more_is_an_error_that_names_them(
    tmp_path: Path, names: tuple[str, ...]
) -> None:
    for name in names:
        (tmp_path / name).write_text(_service("web"))
    before = _listing(tmp_path)

    result = _run(["init"], tmp_path)

    assert result.returncode == 2
    assert result.stdout == ""
    assert "init found more than one Compose file here" in result.stderr
    for name in names:
        assert name in result.stderr
    assert "pass FILE, or -f" in result.stderr
    assert _listing(tmp_path) == before


def test_check_grades_both_which_is_why_init_stops(tmp_path: Path) -> None:
    """The reason for the error, pinned: `check` reports every found file."""
    (tmp_path / "compose.yaml").write_text(_service("one"))
    (tmp_path / "docker-compose.yml").write_text(_service("two"))

    check = _run(["--format", "json"], tmp_path)

    assert check.returncode == 1
    assert '"service": "one"' in check.stdout
    assert '"service": "two"' in check.stdout


def test_naming_one_of_two_works(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(_service("one"))
    (tmp_path / "docker-compose.yml").write_text(_service("two"))

    result = _run(["init", "compose.yaml"], tmp_path)

    assert result.returncode == 0, result.stderr
    config = (tmp_path / ".compose-lint.yml").read_text()
    assert "one" in config
    assert "two" not in config


def test_naming_both_as_one_project_works(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(_service("one"))
    (tmp_path / "docker-compose.yml").write_text(_service("two"))

    result = _run(["init", "-f", "compose.yaml", "-f", "docker-compose.yml"], tmp_path)

    assert result.returncode == 0, result.stderr
    config = (tmp_path / ".compose-lint.yml").read_text()
    assert "one" in config
    assert "two" in config


# --- none: the error `check` gives --------------------------------------


@pytest.mark.parametrize("present", [(), ("compose.prod.yml",), ("stack.yml",)])
def test_none_found_is_the_error_check_gives(
    tmp_path: Path, present: tuple[str, ...]
) -> None:
    for name in present:
        (tmp_path / name).write_text(_service("web"))
    before = _listing(tmp_path)

    init = _run(["init"], tmp_path)
    check = _run([], tmp_path)

    assert init.returncode == 2
    assert check.returncode == 2
    assert "no Compose files found" in init.stderr
    assert init.stderr == check.stderr
    assert _listing(tmp_path) == before


def test_parent_directories_are_not_searched(tmp_path: Path) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))
    below = tmp_path / "sub"
    below.mkdir()

    result = _run(["init"], below)

    assert result.returncode == 2
    assert "no Compose files found" in result.stderr
    assert not (below / ".compose-lint.yml").exists()
    assert not (tmp_path / ".compose-lint.yml").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="needs a symbolic link")
def test_a_found_file_that_links_outside_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    outside = tmp_path / "outside.yml"
    outside.write_text(_service("web"))
    (repo / "compose.yml").symlink_to(outside)

    result = _run(["init"], repo)

    assert result.returncode == 2
    assert "outside the repository" in result.stderr
    assert "no Compose file was left to lint" in result.stderr
    assert not (repo / ".compose-lint.yml").exists()


# --- the same, in this process ------------------------------------------


def _main(
    cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    monkeypatch.chdir(cwd)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["init"])
    code = stopped.value.code
    assert isinstance(code, int)
    return code, capsys.readouterr().err


def test_in_process_one_file_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yml").write_text(_service("web"))

    code, err = _main(tmp_path, monkeypatch, capsys)

    assert code == 0, err
    assert "init uses compose.yml" in err
    assert (tmp_path / ".compose-lint.yml").is_file()


def test_in_process_two_files_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "compose.yaml").write_text(_service("one"))
    (tmp_path / "docker-compose.yml").write_text(_service("two"))

    code, err = _main(tmp_path, monkeypatch, capsys)

    assert code == 2
    assert "more than one Compose file here: compose.yaml, docker-compose.yml" in err
    assert not (tmp_path / ".compose-lint.yml").exists()


def test_in_process_none_found_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, err = _main(tmp_path, monkeypatch, capsys)

    assert code == 2
    assert "no Compose files found" in err


# --- found by review before 1.10.0 --------------------------------------
#
# The config is written beside the project's first file. A `COMPOSE_FILE`
# list can start in another directory, and through a linked directory that
# can be any directory in the repository. With no file named, `init` writes
# only into the directory it was run in.


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo


def test_a_list_that_starts_in_a_subdirectory_is_not_written_there(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    (repo / "sub").mkdir()
    (repo / "sub" / "base.yml").write_text(_service("web"))
    (repo / "compose.yml").write_text(_service("extra"))
    (repo / ".env").write_text("COMPOSE_FILE=sub/base.yml:compose.yml\n")

    result = _run(["init"], repo)

    assert result.returncode == 2
    assert result.stdout == ""
    assert "not in the current directory" in result.stderr
    assert "sub/" in result.stderr
    assert "pass FILE, or -f" in result.stderr
    assert not (repo / "sub" / ".compose-lint.yml").exists()
    assert not (repo / ".compose-lint.yml").exists()


def test_naming_a_file_of_that_list_still_writes_beside_the_first(
    tmp_path: Path,
) -> None:
    """Unchanged: a named file is the user pointing at the project."""
    repo = _repo(tmp_path)
    (repo / "sub").mkdir()
    (repo / "sub" / "base.yml").write_text(_service("web"))
    (repo / "compose.yml").write_text(_service("extra"))
    (repo / ".env").write_text("COMPOSE_FILE=sub/base.yml:compose.yml\n")

    result = _run(["init", "compose.yml"], repo)

    assert result.returncode == 0, result.stderr
    assert (repo / "sub" / ".compose-lint.yml").is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="needs a symbolic link")
def test_a_linked_directory_cannot_send_the_config_elsewhere(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    victim = repo / "victim"
    here = repo / "untrusted"
    victim.mkdir()
    here.mkdir()
    (victim / "compose.yml").write_text(_service("db"))
    (here / "x").symlink_to("../victim", target_is_directory=True)
    (here / ".env").write_text("COMPOSE_FILE=x/compose.yml\n")

    result = _run(["init"], here)

    assert result.returncode == 2
    assert "not in the current directory" in result.stderr
    assert not (victim / ".compose-lint.yml").exists()
    assert _listing(victim) == {"compose.yml"}


@pytest.mark.skipif(sys.platform == "win32", reason="needs a symbolic link")
def test_a_link_to_the_parent_directory_is_not_followed_to_write(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    app = repo / "app"
    app.mkdir()
    (repo / "compose.yml").write_text(_service("web"))
    (app / "up").symlink_to("..", target_is_directory=True)
    (app / ".env").write_text("COMPOSE_FILE=up/compose.yml\n")

    result = _run(["init"], app)

    assert result.returncode == 2
    assert not (repo / ".compose-lint.yml").exists()


def test_a_list_can_choose_one_of_two_standard_names(tmp_path: Path) -> None:
    """Two standard names are one project when `COMPOSE_FILE` says which.

    `check` grades only the selected file here, so `init` baselines it.
    """
    (tmp_path / "compose.yml").write_text(_service("one"))
    (tmp_path / "docker-compose.yml").write_text(_service("two"))
    (tmp_path / ".env").write_text("COMPOSE_FILE=docker-compose.yml\n")

    init = _run(["init"], tmp_path)
    check = _run(["--fail-on", "low"], tmp_path)
    without_env = _run(["init", "--no-env", "--force"], tmp_path)

    assert init.returncode == 0, init.stderr
    assert "init uses docker-compose.yml" in init.stderr
    assert check.returncode == 0, check.stdout + check.stderr
    assert without_env.returncode == 2
    assert "more than one Compose file here" in without_env.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="needs a symbolic link")
def test_a_refused_second_file_is_said_and_check_holds_at_2(tmp_path: Path) -> None:
    """One file `init` can read and one it refuses is one project, with a gap.

    `init` writes the baseline and says the gap; `check` exits 2 on the gap
    whatever the config holds, as it does when the file is named.
    """
    repo = _repo(tmp_path)
    outside = tmp_path / "outside.yml"
    outside.write_text(_service("out"))
    (repo / "compose.yml").write_text(_service("web"))
    (repo / "compose.yaml").symlink_to(outside)

    init = _run(["init"], repo)
    check = _run(["--fail-on", "low"], repo)

    assert init.returncode == 0, init.stderr
    assert "compose.yaml" in init.stderr
    assert "outside the repository" in init.stderr
    assert check.returncode == 2


def test_in_process_a_list_starting_elsewhere_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    (repo / "sub").mkdir()
    (repo / "sub" / "base.yml").write_text(_service("web"))
    (repo / ".env").write_text("COMPOSE_FILE=sub/base.yml\n")

    code, err = _main(repo, monkeypatch, capsys)

    assert code == 2
    # The file is named with the platform's separator, the directory with `/`.
    assert "base.yml, which is not in the current directory" in err
    assert "written in sub/." in err
    assert not (repo / "sub" / ".compose-lint.yml").exists()
