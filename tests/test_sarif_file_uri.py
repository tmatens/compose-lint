"""SARIF ``file:`` URIs are built without ``Path.as_uri``.

From Python 3.14 ``Path.as_uri`` imports ``urllib.request``, which loads
``http.client``, ``socket`` and ``ssl``. compose-lint opens no connection, and
a SARIF run used to be the one path that loaded them. ``_file_uri`` writes the
same URI from ``urllib.parse`` alone.
"""

from __future__ import annotations

import os
import subprocess
import sys
import warnings
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from compose_lint.formatters.sarif import _file_uri

_NETWORK_MODULES = ("ssl", "_ssl", "socket", "http.client", "urllib.request")


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/srv/app/compose.yml",
        "/tmp/my dir/café.yml",
        "/a/100%/x#y?z.yml",
        "/a/b:c/d@e/~f/g+h,i;j=k.yml",
        "/a/[b]/{c}/'d'/\"e\".yml",
        "/日本語/ファイル.yml",
        "//double/slash.yml",
    ],
)
def test_it_matches_as_uri_on_the_running_python(path: str) -> None:
    posix = PurePosixPath(path)
    with warnings.catch_warnings():
        # PurePath.as_uri is deprecated from 3.14; the comparison is the point.
        warnings.simplefilter("ignore", DeprecationWarning)
        expected = posix.as_uri()
    assert _file_uri(posix) == expected


@pytest.mark.skipif(os.name != "posix", reason="needs a POSIX filesystem encoding")
def test_a_name_byte_that_is_not_utf8_is_encoded_as_that_byte() -> None:
    path = PurePosixPath(os.fsdecode(b"/srv/caf\xe9.yml"))
    assert _file_uri(path) == "file:///srv/caf%E9.yml"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("C:\\Users\\me\\compose.yml", "file:///C:/Users/me/compose.yml"),
        ("c:\\my dir\\a#b.yml", "file:///c:/my%20dir/a%23b.yml"),
        ("\\\\host\\share\\dir\\compose.yml", "file://host/share/dir/compose.yml"),
    ],
)
def test_windows_paths_keep_the_drive_and_share_forms(path: str, expected: str) -> None:
    assert _file_uri(PureWindowsPath(path)) == expected


def _loaded_after(*argv: str, cwd: Path) -> set[str]:
    """Run the CLI in a fresh interpreter; return the network modules it added.

    Modules already loaded before compose-lint is imported are left out: under
    coverage measurement the interpreter's startup hook loads ``socket`` itself.
    """
    code = (
        "import sys\n"
        f"names = {_NETWORK_MODULES!r}\n"
        "before = {n for n in names if n in sys.modules}\n"
        "from compose_lint.cli import main\n"
        "try:\n"
        "    main(sys.argv[1:])\n"
        "except SystemExit:\n"
        "    pass\n"
        "print('LOADED=' + ','.join("
        "n for n in names if n in sys.modules and n not in before), "
        "file=sys.stderr)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code, *argv],
        capture_output=True,
        text=True,
        cwd=cwd,
        check=True,
    )
    line = next(ln for ln in proc.stderr.splitlines() if ln.startswith("LOADED="))
    return {name for name in line.removeprefix("LOADED=").split(",") if name}


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_a_check_loads_no_network_module(fmt: str, tmp_path: Path) -> None:
    # A file with a finding, outside the working directory: SARIF then writes
    # both the base URI and an absolute artifact URI.
    project = tmp_path / "project"
    project.mkdir()
    compose = project / "compose.yml"
    compose.write_text(
        "services:\n  web:\n    image: nginx\n    privileged: true\n",
        encoding="utf-8",
    )
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    assert _loaded_after("--format", fmt, str(compose), cwd=cwd) == set()


def test_init_and_fix_load_no_network_module(tmp_path: Path) -> None:
    compose = tmp_path / "compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx\n", encoding="utf-8")
    assert _loaded_after("fix", str(compose), cwd=tmp_path) == set()
    assert _loaded_after("init", str(compose), cwd=tmp_path) == set()
