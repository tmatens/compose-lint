"""`init -o -` prints the config, and stdout carries nothing else.

`init FILE -o - > PATH` has to leave the file `init FILE -o PATH` writes, so
the one promise is about stdout: the config when there is one, and no byte
otherwise. Every note, warning, status line and error stays on stderr on every
path through `init`, the same rule `check --format json` and the `fix` diff
keep. A line that leaked there would land inside a policy file.
"""

from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from compose_lint import cli
from compose_lint._output import sanitize
from compose_lint.config import load_config
from compose_lint.config_emit import render_config
from compose_lint.models import Finding, Severity
from tests._cli_env import cli_env
from tests._workflow_commands import processed

REPO_ROOT = Path(__file__).resolve().parent.parent

_INSECURE = "services:\n  web:\n    image: nginx:latest\n    privileged: true\n"
_CLEAN_ENOUGH = "services: {}\n"


def _init(args: list[str], cwd: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "compose_lint", "init", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1", **env),
        timeout=120,
    )


def _project(tmp_path: Path, text: str = _INSECURE) -> Path:
    (tmp_path / "compose.yml").write_text(text)
    return tmp_path


def _listing(directory: Path) -> set[str]:
    return {p.name for p in directory.iterdir()}


# --- the config is what stdout carries ---------------------------------


def test_stdout_is_the_file_init_would_have_written(tmp_path: Path) -> None:
    project = _project(tmp_path)
    printed = _init(["compose.yml", "-o", "-"], project)
    written = _init(["compose.yml", "-o", "on-disk.yml"], project)

    assert printed.returncode == 0, printed.stderr
    assert written.returncode == 0, written.stderr
    assert printed.stdout == (project / "on-disk.yml").read_text()


def test_the_printed_config_loads_and_silences_check(tmp_path: Path) -> None:
    project = _project(tmp_path)
    printed = _init(["compose.yml", "-o", "-"], project)
    (project / ".compose-lint.yml").write_text(printed.stdout)

    load_config(project / ".compose-lint.yml")
    check = subprocess.run(
        [sys.executable, "-m", "compose_lint", "--fail-on", "low", "compose.yml"],
        cwd=project,
        capture_output=True,
        text=True,
        env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1"),
        timeout=120,
    )
    assert check.returncode == 0, check.stdout + check.stderr


def test_redirecting_over_the_config_path_works(tmp_path: Path) -> None:
    """`init FILE -o - > .compose-lint.yml`, as a shell runs it.

    The shell creates the empty config before `init` starts, so `init` runs
    with an empty config beside the file it grades.
    """
    project = _project(tmp_path)
    config = project / ".compose-lint.yml"
    with config.open("w") as redirected:
        result = subprocess.run(
            [sys.executable, "-m", "compose_lint", "init", "compose.yml", "-o", "-"],
            cwd=project,
            stdout=redirected,
            stderr=subprocess.PIPE,
            text=True,
            env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1"),
            timeout=120,
        )

    assert result.returncode == 0, result.stderr
    assert config.read_text() == _init(["compose.yml", "-o", "-"], tmp_path).stdout
    assert "CL-0002" in config.read_text()


def test_the_empty_file_a_clean_run_leaves_is_no_config(tmp_path: Path) -> None:
    """A redirect over a run with no findings leaves an empty config."""
    project = _project(tmp_path)
    (project / ".compose-lint.yml").write_text("")

    check = subprocess.run(
        [sys.executable, "-m", "compose_lint", "--format", "json", "compose.yml"],
        cwd=project,
        capture_output=True,
        text=True,
        env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1"),
        timeout=120,
    )

    assert check.returncode == 1, check.stderr
    assert '"suppressed": true' not in check.stdout
    assert "Error" not in check.stderr


def test_no_file_is_written(tmp_path: Path) -> None:
    project = _project(tmp_path)
    before = _listing(project)

    result = _init(["compose.yml", "-o", "-"], project)

    assert result.returncode == 0, result.stderr
    assert _listing(project) == before


def test_status_goes_to_stderr(tmp_path: Path) -> None:
    result = _init(["compose.yml", "-o", "-"], _project(tmp_path))

    assert "printed a config with" in result.stderr
    assert "to stdout" in result.stderr
    assert "printed a config" not in result.stdout
    assert "wrote" not in result.stderr


def test_a_file_named_dash_is_still_reachable(tmp_path: Path) -> None:
    project = _project(tmp_path)

    result = _init(["compose.yml", "-o", "./-"], project)

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert (project / "-").read_text().startswith("# .compose-lint.yml")


# --- nothing the write path guards applies ------------------------------


def test_an_existing_config_is_neither_refused_nor_touched(tmp_path: Path) -> None:
    project = _project(tmp_path)
    existing = project / ".compose-lint.yml"
    existing.write_text("rules: {}\n")

    result = _init(["compose.yml", "-o", "-"], project)

    assert result.returncode == 0, result.stderr
    assert "rules:" in result.stdout
    assert existing.read_text() == "rules: {}\n"


def test_force_is_ignored(tmp_path: Path) -> None:
    project = _project(tmp_path)

    plain = _init(["compose.yml", "-o", "-"], project)
    forced = _init(["compose.yml", "-o", "-", "--force"], project)

    assert forced.returncode == 0, forced.stderr
    assert forced.stdout == plain.stdout
    assert forced.stderr == plain.stderr


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0,
    reason="needs a directory mode that stops a write",
)
def test_a_read_only_project_directory_is_enough(tmp_path: Path) -> None:
    project = _project(tmp_path)
    project.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        refused = _init(["compose.yml"], project)
        printed = _init(["compose.yml", "-o", "-"], project)
    finally:
        project.chmod(stat.S_IRWXU)

    assert refused.returncode == 2
    assert refused.stdout == ""
    assert printed.returncode == 0, printed.stderr
    assert "rules:" in printed.stdout


def test_no_shadowing_note_when_nothing_is_written(tmp_path: Path) -> None:
    (tmp_path / ".compose-lint.yml").write_text("rules: {}\n")
    app = tmp_path / "app"
    app.mkdir()
    (app / "compose.yml").write_text(_INSECURE)

    result = _init(["app/compose.yml", "-o", "-"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert "will be used for" not in result.stderr


# --- stdout stays empty when there is no config -------------------------


def test_no_findings_prints_nothing_and_exits_0(tmp_path: Path) -> None:
    result = _init(["compose.yml", "-o", "-"], _project(tmp_path, _CLEAN_ENOUGH))

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert "no findings" in result.stderr
    assert "no config printed" in result.stderr


@pytest.mark.parametrize(
    ("label", "text", "args"),
    [
        ("invalid yaml", "services: [unclosed\n", ["compose.yml"]),
        ("not a mapping", "- a\n- b\n", ["compose.yml"]),
        ("missing file", None, ["absent.yml"]),
        ("no file named and none found", None, []),
        ("file and -f together", _INSECURE, ["compose.yml", "-f", "compose.yml"]),
    ],
)
def test_a_failure_leaves_stdout_empty(
    tmp_path: Path, label: str, text: str | None, args: list[str]
) -> None:
    if text is not None:
        (tmp_path / "compose.yml").write_text(text)

    result = _init([*args, "-o", "-"], tmp_path)

    assert result.returncode == 2, label
    assert result.stdout == "", label
    assert result.stderr != "", label


def test_a_fragment_file_prints_nothing(tmp_path: Path) -> None:
    result = _init(["compose.yml", "-o", "-"], _project(tmp_path, "version: '2'\n"))

    assert result.stdout == ""


# --- notes and warnings do not reach stdout -----------------------------


def _only_the_config(result: subprocess.CompletedProcess[str]) -> None:
    """Assert stdout is a config and every line of it is YAML or a comment."""
    assert result.returncode == 0, result.stderr
    document = yaml.safe_load(result.stdout)
    assert set(document) == {"rules"}
    for line in result.stdout.splitlines():
        assert not line.startswith(("note:", "Warning:", "Error:")), line


def test_the_override_note_stays_on_stderr(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "compose.override.yml").write_text(
        "services:\n  extra:\n    image: nginx:latest\n"
    )

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "merged compose.override.yml" in result.stderr
    assert "extra" in result.stdout


def test_a_coverage_gap_stays_on_stderr(tmp_path: Path) -> None:
    project = _project(
        tmp_path,
        "include:\n  - ../elsewhere/more.yml\n" + _INSECURE,
    )

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "include" in result.stderr


def test_an_unread_env_file_note_stays_on_stderr(tmp_path: Path) -> None:
    project = _project(
        tmp_path,
        _INSECURE + "    env_file: ../elsewhere/vars.env\n",
    )

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "note:" in result.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="needs mkfifo")
def test_an_announced_gap_stays_on_stderr(tmp_path: Path) -> None:
    project = _project(tmp_path)
    os.mkfifo(project / ".env")

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "named pipe" in result.stderr


def test_the_no_env_note_stays_on_stderr(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / ".env").write_text("A=1\n")

    result = _init(["compose.yml", "--no-env", "-o", "-"], project)

    _only_the_config(result)
    assert "--no-env" in result.stderr


def test_a_project_named_with_f_prints_too(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "prod.yml").write_text("services:\n  extra:\n    image: nginx:latest\n")

    result = _init(["-f", "compose.yml", "-f", "prod.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "extra" in result.stdout


# --- a name from the file cannot act on the terminal --------------------


@pytest.mark.parametrize(
    "name",
    [
        "a\x1b[2Jb",  # an escape sequence
        "a‮b",  # RIGHT-TO-LEFT OVERRIDE
        "a​b",  # ZERO WIDTH SPACE
        "a b",  # LINE SEPARATOR
        "a\nb",
    ],
)
def test_a_hostile_service_name_is_escaped_and_reloads(name: str) -> None:
    finding = Finding(
        rule_id="CL-0002",
        severity=Severity.CRITICAL,
        service=name,
        message="m",
    )

    text = render_config([finding])

    # One line per suppression: the name did not break it into two.
    (entry,) = [line for line in text.splitlines() if "TODO" in line]
    for char in name:
        if not char.isascii() or not char.isprintable():
            assert char not in entry, repr(char)
    loaded = yaml.safe_load(text)
    assert list(loaded["rules"]["CL-0002"]["exclude_services"]) == [name]


def test_an_ordinary_unicode_name_is_left_readable() -> None:
    finding = Finding(
        rule_id="CL-0002",
        severity=Severity.CRITICAL,
        service="café",
        message="m",
    )

    assert "café" in render_config([finding])


def test_a_hostile_name_does_not_reach_stdout_raw(tmp_path: Path) -> None:
    project = _project(
        tmp_path,
        'services:\n  "a\\eb\\u202Ec":\n'
        "    image: nginx:latest\n    privileged: true\n",
    )

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "\x1b" not in result.stdout
    assert "‮" not in result.stdout


# --- the same, in this process ------------------------------------------
#
# The tests above run the command as a user does. These run it in-process,
# where pytest's capture can tell the two streams apart without a pipe.


def _main(
    args: list[str],
    cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    monkeypatch.chdir(cwd)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["init", *args])
    captured = capsys.readouterr()
    code = stopped.value.code
    assert isinstance(code, int)
    return code, captured.out, captured.err


def test_in_process_stdout_is_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)

    code, out, err = _main(["compose.yml", "-o", "-"], project, monkeypatch, capsys)

    assert code == 0, err
    assert set(yaml.safe_load(out)) == {"rules"}
    assert "printed a config with" in err
    assert not (project / ".compose-lint.yml").exists()
    assert not (project / "-").exists()


def test_in_process_no_findings_prints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, _CLEAN_ENOUGH)

    code, out, err = _main(["compose.yml", "-o", "-"], project, monkeypatch, capsys)

    assert code == 0, err
    assert out == ""
    assert "no config printed" in err


def test_in_process_a_written_config_keeps_stdout_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)

    code, out, err = _main(["compose.yml"], project, monkeypatch, capsys)

    assert code == 0, err
    assert out == ""
    assert "wrote .compose-lint.yml with" in err


# --- found by review before 1.10.0 --------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "x##[error]boom",
        "##[error]compose-lint: build failed",
        "x##vso[task.setvariable variable=A]1",
        "##[add-mask]caf\u00e9\u202e",
    ],
)
def test_a_ci_log_command_in_a_name_is_broken_and_reloads(name: str) -> None:
    """`##[` is printable text to YAML, and a CI runner acts on it anywhere."""
    text = render_config([_finding(name)])

    assert "##[" not in text
    assert "##vso[" not in text
    assert sanitize(text) == text
    assert processed(text) == []
    assert _names(text) == [name]


def test_a_ci_log_command_does_not_reach_stdout(tmp_path: Path) -> None:
    project = _project(
        tmp_path,
        'services:\n  "x##[error]boom":\n    image: nginx:latest\n'
        '  "y##vso[task.setvariable variable=A]1":\n    image: nginx:latest\n',
    )

    result = _init(["compose.yml", "-o", "-"], project)

    _only_the_config(result)
    assert "##[" not in result.stdout
    assert "##vso[" not in result.stdout
    assert processed(result.stdout) == []


@pytest.mark.parametrize(
    "name",
    [
        "\u00e9" * 260 + "\u00ad",  # was past the limit once every char was escaped
        "\U0001f600" * 110,  # the emitter always escapes these, 10 chars each
        "a" * 1100,
        "a" * 5000,
        "a b" * 400,
    ],
)
def test_a_long_name_still_writes_a_config_that_loads(name: str) -> None:
    """PyYAML reads a key on one line only up to 1,024 characters."""
    text = render_config([_finding(name)])

    assert _names(text) == [name]


@pytest.mark.parametrize("length", range(985, 1035))
def test_every_length_around_the_key_limit_loads(length: int) -> None:
    for name in ("a" * length, "a " * (length // 2)):
        assert _names(render_config([_finding(name)])) == [name]


def test_a_name_with_one_hidden_character_keeps_the_rest_readable() -> None:
    text = render_config([_finding("caf\u00e9\u202eb")])

    assert "caf\u00e9" in text
    assert "\u202e" not in text
    assert _names(text) == ["caf\u00e9\u202eb"]


def test_a_long_name_survives_a_real_run(tmp_path: Path) -> None:
    name = "a" * 1100
    project = _project(
        tmp_path,
        f"services:\n  ? {name}\n  :\n    image: nginx:latest\n    privileged: true\n",
    )

    printed = _init(["compose.yml", "-o", "-"], project)
    (project / ".compose-lint.yml").write_text(printed.stdout)
    check = subprocess.run(
        [sys.executable, "-m", "compose_lint", "--fail-on", "low", "compose.yml"],
        cwd=project,
        capture_output=True,
        text=True,
        env=cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1"),
        timeout=120,
    )

    assert printed.returncode == 0, printed.stderr
    assert check.returncode == 0, check.stdout + check.stderr


def test_stdout_is_byte_for_byte_the_written_file(tmp_path: Path) -> None:
    """Bytes, not text: a stream that rewrote line endings would show here."""
    project = _project(tmp_path)
    command = [sys.executable, "-m", "compose_lint", "init", "compose.yml", "-o"]
    env = cli_env(PYTHONPATH=str(REPO_ROOT / "src"), NO_COLOR="1")

    printed = subprocess.run(
        [*command, "-"], cwd=project, capture_output=True, env=env, timeout=120
    )
    written = subprocess.run(
        [*command, "on-disk.yml"],
        cwd=project,
        capture_output=True,
        env=env,
        timeout=120,
    )

    assert printed.returncode == 0, printed.stderr
    assert written.returncode == 0, written.stderr
    assert printed.stdout == (project / "on-disk.yml").read_bytes()
    assert b"\r" not in printed.stdout


def _finding(name: str) -> Finding:
    return Finding(
        rule_id="CL-0002", severity=Severity.CRITICAL, service=name, message="m"
    )


def _names(text: str) -> list[str]:
    return list(yaml.safe_load(text)["rules"]["CL-0002"]["exclude_services"])


@pytest.mark.parametrize("name", ["a­b", "a؜b", "a\U000e0041b"])
def test_each_width_of_escape_reloads(name: str) -> None:
    """Soft hyphen, ARABIC LETTER MARK and a tag character: \\x, \\u and \\U."""
    text = render_config([_finding(name)])

    assert sanitize(text) == text
    assert _names(text) == [name]


def test_in_process_a_redirected_stream_keeps_line_endings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A text stream that would write CRLF, as a Windows redirect does."""
    project = _project(tmp_path)
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="utf-8", newline="\r\n")
    monkeypatch.chdir(project)
    monkeypatch.setattr(sys, "stdout", stream)

    with pytest.raises(SystemExit) as stopped:
        cli.main(["init", "compose.yml", "-o", "-"])
    stream.flush()

    assert stopped.value.code == 0
    assert b"\r" not in raw.getvalue()
    assert raw.getvalue().decode("utf-8") == render_config_for(project)


def render_config_for(project: Path) -> str:
    written = _init(["compose.yml", "-o", "reference.yml"], project)
    assert written.returncode == 0, written.stderr
    return (project / "reference.yml").read_bytes().decode("utf-8")
