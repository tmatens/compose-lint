"""scripts/wolfi_lock_bump.py: the changelog edit and the summary, offline."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "wolfi_lock_bump.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
_spec = importlib.util.spec_from_file_location("wolfi_lock_bump", SCRIPT)
assert _spec is not None and _spec.loader is not None
bump = importlib.util.module_from_spec(_spec)
sys.modules["wolfi_lock_bump"] = bump
_spec.loader.exec_module(bump)

# The script imports its sibling by name; take the module it loaded.
check = sys.modules["check_changelog_unreleased"]

OLD = "glibc-2.44=2.44-r31\npython-3.15=3.15.2-r0\nzlib=1.4-r0\n"
NEW = "glibc-2.44=2.44-r32\npython-3.15=3.15.2-r0\nxz=5.8-r0\n"
OLD_ID, NEW_ID = check.lock_id(OLD), check.lock_id(NEW)


def _doc(body: str) -> str:
    return f"# Changelog\n\n## [Unreleased]\n{body}\n## [1.0.0] - 2026-09-01\n\n- old\n"


def _accepted(text: str) -> None:
    assert check.validate(text, require_content=True) is None
    assert check.missing_image_packages_entry(text, NEW, OLD) is None


def test_moved_lists_changes_additions_and_removals() -> None:
    assert bump.moved(OLD, NEW) == [
        ("glibc-2.44", "2.44-r31", "2.44-r32"),
        ("xz", "", "5.8-r0"),
        ("zlib", "1.4-r0", ""),
    ]
    assert bump.moved(OLD, OLD) == []


def test_summary_has_a_table_per_lock_that_changed() -> None:
    text = bump.summary(bump.moved(OLD, NEW), [])
    assert "**Runtime image**" in text and "Build stage only" not in text
    assert "| `glibc-2.44` | 2.44-r31 | 2.44-r32 |" in text
    assert "| `xz` | added | 5.8-r0 |" in text
    assert "| `zlib` | 1.4-r0 | removed |" in text
    assert "Build stage only" in bump.summary([], [("busybox", "1", "2")])


def test_an_entry_naming_the_old_lock_is_rewritten_in_place() -> None:
    body = f"\n### Changed\n\n- **A new base.** The lock is `{OLD_ID}…`.\n"
    out = bump.update_changelog(_doc(body), OLD_ID, NEW_ID)
    assert f"- **A new base.** The lock is `{NEW_ID}…`." in out
    assert OLD_ID not in out
    _accepted(out)


def test_an_entry_already_naming_the_new_lock_is_left_alone() -> None:
    doc = _doc(f"\n### Changed\n\n- lock `{NEW_ID}…`\n")
    assert bump.update_changelog(doc, OLD_ID, NEW_ID) == doc


def test_the_entry_joins_an_existing_changed_section() -> None:
    body = (
        "\n### Added\n\n- a thing\n\n### Changed\n\n- a change\n"
        "\n### Fixed\n\n- a fix\n"
    )
    out = bump.update_changelog(_doc(body), OLD_ID, NEW_ID)
    assert out.index("- a change") < out.index(NEW_ID) < out.index("### Fixed")
    _accepted(out)


@pytest.mark.parametrize(
    "body",
    [
        "\n",
        "\n### Added\n\n- a thing\n",
        "\n### Fixed\n\n- a fix\n",
        "\n### Added\n\n- a thing\n\n### Security\n\n- x. No advisory: dev only.\n",
    ],
)
def test_a_changed_section_is_created_in_its_ordered_place(body: str) -> None:
    out = bump.update_changelog(_doc(body), OLD_ID, NEW_ID)
    assert out.count("### Changed") == 1
    assert "## [1.0.0] - 2026-09-01\n\n- old\n" in out
    _accepted(out)


def test_an_entry_in_a_released_section_is_not_touched() -> None:
    doc = _doc("\n").replace("- old", f"- lock `{OLD_ID}…`")
    out = bump.update_changelog(doc, OLD_ID, NEW_ID)
    assert f"- lock `{OLD_ID}…`" in out
    _accepted(out)


def test_a_changelog_with_no_unreleased_section_is_an_error() -> None:
    with pytest.raises(ValueError, match="Unreleased"):
        bump.update_changelog("# Changelog\n", OLD_ID, NEW_ID)


def _repo(tmp_path: Path, changelog: str) -> Path:
    (tmp_path / "docker").mkdir()
    (tmp_path / "docker" / "wolfi-runtime.lock").write_text(OLD, encoding="utf-8")
    (tmp_path / "docker" / "wolfi-build.lock").write_text(OLD, encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    for cmd in (
        ["git", "init", "-q"],
        ["git", "add", "-A"],
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    ):
        subprocess.run(cmd, cwd=tmp_path, check=True)
    return tmp_path


def _run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


def test_unchanged_locks_exit_zero_and_leave_the_changelog(tmp_path: Path) -> None:
    repo = _repo(tmp_path, _doc("\n"))
    proc = _run(repo)
    assert proc.returncode == 0, proc.stderr
    assert (repo / "CHANGELOG.md").read_text(encoding="utf-8") == _doc("\n")


def test_a_runtime_change_exits_one_and_writes_the_entry(tmp_path: Path) -> None:
    repo = _repo(tmp_path, _doc("\n"))
    (repo / "docker" / "wolfi-runtime.lock").write_text(NEW, encoding="utf-8")
    output = repo / "out.txt"
    proc = _run(repo, "--github-output", str(output))
    assert proc.returncode == 1, proc.stderr
    _accepted((repo / "CHANGELOG.md").read_text(encoding="utf-8"))
    written = output.read_text(encoding="utf-8")
    assert "runtime=true" in written and "| `glibc-2.44` |" in written


def test_a_build_only_change_needs_no_changelog_entry(tmp_path: Path) -> None:
    repo = _repo(tmp_path, _doc("\n"))
    (repo / "docker" / "wolfi-build.lock").write_text(NEW, encoding="utf-8")
    output = repo / "out.txt"
    proc = _run(repo, "--github-output", str(output))
    assert proc.returncode == 1, proc.stderr
    assert (repo / "CHANGELOG.md").read_text(encoding="utf-8") == _doc("\n")
    assert "runtime=false" in output.read_text(encoding="utf-8")
    assert "Build stage only" in proc.stdout


def test_a_missing_lock_is_an_error(tmp_path: Path) -> None:
    repo = _repo(tmp_path, _doc("\n"))
    (repo / "docker" / "wolfi-runtime.lock").unlink()
    assert _run(repo).returncode == 2
