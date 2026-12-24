"""Tests for the release-notes image section (scripts/release_vuln_notes.py).

Runs the actual script as a subprocess — the same entry point the release
workflow invokes — over synthetic Docker Scout payloads.

Two failures matter most. Calling a CVE fixed when the image does not carry
the fix would be a false claim in published release notes, and a broken scan
rendered as an empty section would read as "nothing was fixed".
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "release_vuln_notes.py"

SCORES = {"CVE-2026-0011": "5.0", "CVE-2026-0012": "7.5", "CVE-2026-0013": "4.3"}


def _result(
    cve: str,
    name: str,
    version: str,
    source: str,
    fixed: str,
    kind: str = "apk/wolfi",
) -> list[object]:
    """One CVE in one installed package, under the identifiers Scout lists."""
    base = f"pkg:{kind}/{name}@{version}?arch=x86_64"
    upstream = "" if name == source else f"&upstream={source}"
    purls = [f"{base}&distro=wolfi{upstream}", f"{base}&origin={source}"]
    return [
        {
            "ruleId": cve,
            "message": {
                "text": f"Package          :{purl}   \nFixed version    :{fixed}   \n"
            },
        }
        for purl in purls
    ]


def _sarif(results: list[object]) -> dict[str, object]:
    rules = [
        {"id": cve, "properties": {"security-severity": score}}
        for cve, score in SCORES.items()
    ]
    return {"runs": [{"tool": {"driver": {"rules": rules}}, "results": results}]}


LOCK = {
    "glibc-2.44": "2.44-r38",
    "ld-linux-2.44": "2.44-r38",
    "python-3.15": "3.15.3_git20261218-r0",
}


def run(
    tmp_path: Path,
    previous: object | None,
    current: object | None,
    lock: dict[str, str] | None = LOCK,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    out = tmp_path / "section.md"
    paths = []
    for name, payload in (("previous", previous), ("current", current)):
        path = tmp_path / f"{name}.sarif"
        if payload is not None:
            path.write_text(json.dumps(payload), "utf-8")
        paths.append(path)
    lock_path = tmp_path / "runtime.lock"
    if lock is not None:
        lock_path.write_text("".join(f"{k}={v}\n" for k, v in lock.items()), "utf-8")
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--previous-sarif",
        str(paths[0]),
        "--current-sarif",
        str(paths[1]),
        "--lock",
        str(lock_path),
        "--previous-version",
        "1.2.3",
        "--out",
        str(out),
    ]
    return subprocess.run(cmd, capture_output=True, text=True), out


def _rows(section: str) -> list[str]:
    return [line for line in section.splitlines() if line.startswith("| `")]


GLIBC = ("glibc-2.44", "2.44-r33", "glibc-2.44", "2.44-r34")
LD = ("ld-linux-2.44", "2.44-r33", "glibc-2.44", "2.44-r34")
PYTHON = (
    "python-3.15",
    "3.15.3_git20261211-r0",
    "python-3.15",
    "3.15.3_git20261218-r0",
)

PREVIOUS = _sarif(
    [
        *_result("CVE-2026-0011", *GLIBC),
        *_result("CVE-2026-0012", *GLIBC),
        *_result("CVE-2026-0012", *LD),
        *_result("CVE-2026-0013", *PYTHON),
    ]
)


def test_fixed_cves_are_listed_with_the_version_that_ships(tmp_path: Path) -> None:
    proc, out = run(tmp_path, PREVIOUS, _sarif([]))
    assert proc.returncode == 0, proc.stderr
    section = out.read_text("utf-8")

    assert section.startswith("### Image vulnerabilities fixed\n")
    assert "This release fixes 3 CVEs that affect the `1.2.3` image." in section
    # The lock is past glibc's fix (r38 against r34) and exactly at python's.
    assert _rows(section) == [
        (
            "| `glibc-2.44` | 2.44-r33 → 2.44-r38 | high "
            "| `CVE-2026-0011`, `CVE-2026-0012` |"
        ),
        (
            "| `python-3.15` | 3.15.3_git20261211-r0 → 3.15.3_git20261218-r0 "
            "| medium | `CVE-2026-0013` |"
        ),
    ]
    assert "fixed: 3" in proc.stdout


def test_a_cve_the_new_image_still_has_is_left_out(tmp_path: Path) -> None:
    # 0013 is unchanged. 0012 is fixed in glibc but still reported for
    # ld-linux. 0011 is reported against a package whose name moved with its
    # version. None of the three is fixed.
    current = _sarif(
        [
            *_result("CVE-2026-0011", "glibc-2.45", "2.45-r0", "glibc-2.45", "2.45-r1"),
            *_result("CVE-2026-0012", *LD),
            *_result("CVE-2026-0013", *PYTHON),
        ]
    )
    proc, out = run(tmp_path, PREVIOUS, current)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text("utf-8") == ""
    assert "fixed: 0" in proc.stdout


def test_a_cve_the_scanner_dropped_without_an_update_is_not_fixed(
    tmp_path: Path,
) -> None:
    # The new scan reports nothing, but the image still ships the versions
    # the previous one did. That is the advisory data moving, not a fix.
    lock = {**LOCK, "glibc-2.44": "2.44-r33", "ld-linux-2.44": "2.44-r33"}
    proc, out = run(tmp_path, PREVIOUS, _sarif([]), lock)
    assert proc.returncode == 0, proc.stderr
    section = out.read_text("utf-8")
    assert "This release fixes 1 CVE that affects the `1.2.3` image." in section
    assert [row.split(" | ")[0] for row in _rows(section)] == ["| `python-3.15`"]


def test_a_cve_is_left_out_when_one_of_its_packages_is_not_updated(
    tmp_path: Path,
) -> None:
    # 0012 covers glibc and ld-linux. glibc moved and ld-linux did not, so
    # 0012 is not fixed; 0011 covers glibc alone and is.
    lock = {**LOCK, "ld-linux-2.44": "2.44-r33"}
    proc, out = run(tmp_path, PREVIOUS, _sarif([]), lock)
    assert proc.returncode == 0, proc.stderr
    section = out.read_text("utf-8")
    assert "`CVE-2026-0011`" in section
    assert "CVE-2026-0012" not in section


def test_a_package_no_longer_in_the_image_is_listed_as_removed(tmp_path: Path) -> None:
    lock = {k: v for k, v in LOCK.items() if k != "python-3.15"}
    proc, out = run(tmp_path, PREVIOUS, _sarif([]), lock)
    assert proc.returncode == 0, proc.stderr
    assert (
        "| `python-3.15` | 3.15.3_git20261211-r0 → removed | medium | `CVE-2026-0013` |"
        in _rows(out.read_text("utf-8"))
    )


def test_a_package_the_lock_does_not_cover_is_not_called_removed(
    tmp_path: Path,
) -> None:
    # A Python distribution is not in the apk lock whether or not the image
    # still has it, so its absence from the lock says nothing.
    previous = _sarif(_result("CVE-2026-0013", "pyyaml", "6.0.2", "", "6.0.3", "pypi"))
    proc, out = run(tmp_path, previous, _sarif([]))
    assert proc.returncode == 0, proc.stderr
    assert out.read_text("utf-8") == ""


@pytest.mark.parametrize(
    ("now", "fixed", "expected"),
    [
        ("2.44-r34", "2.44-r34", True),
        ("2.44-r38", "2.44-r34", True),
        ("2.44-r33", "2.44-r34", False),
        ("2.45-r0", "2.44-r34", True),
        ("2.9-r9", "2.10-r0", False),
        ("3.15.3_git20261218-r0", "3.15.3_git20261218-r0", True),
        ("3.15.3_git20261225-r0", "3.15.3_git20261218-r0", True),
        ("3.15.3_git20261211-r1", "3.15.3_git20261218-r0", False),
        # A different tag on the same numbers is not ordered: a pre-release
        # sorts before the bare version and a snapshot does not.
        ("3.15.3_rc1-r0", "3.15.3-r0", False),
        ("3.15.3-r0", "3.15.3_git20261218-r0", False),
        # Shapes this does not read, and a result that names no fix.
        ("1.0.8a-r1", "1.0.8-r0", False),
        ("2.44-r38", "—", False),
    ],
)
def test_a_version_counts_as_fixed_only_when_it_can_be_ordered(
    tmp_path: Path, now: str, fixed: str, expected: bool
) -> None:
    previous = _sarif(_result("CVE-2026-0011", "pkg", "0.1-r0", "pkg", fixed))
    proc, out = run(tmp_path, previous, _sarif([]), {"pkg": now})
    assert proc.returncode == 0, proc.stderr
    assert bool(out.read_text("utf-8")) is expected


def test_a_cve_new_in_this_release_is_not_mentioned(tmp_path: Path) -> None:
    proc, out = run(tmp_path, _sarif([]), _sarif(_result("CVE-2026-0013", *PYTHON)))
    assert proc.returncode == 0, proc.stderr
    assert out.read_text("utf-8") == ""


def test_a_missing_input_fails_and_writes_nothing(tmp_path: Path) -> None:
    # An input that is not there is not "nothing was fixed".
    cases: list[tuple[object | None, object | None, dict[str, str] | None]] = [
        (None, _sarif([]), LOCK),
        (PREVIOUS, None, LOCK),
        (PREVIOUS, _sarif([]), None),
    ]
    for index, (previous, current, lock) in enumerate(cases):
        case = tmp_path / str(index)
        case.mkdir()
        proc, out = run(case, previous, current, lock)
        assert proc.returncode == 1
        assert "does not exist" in proc.stderr
        assert not out.exists()


def test_a_malformed_input_fails_and_writes_nothing(tmp_path: Path) -> None:
    proc, out = run(tmp_path, PREVIOUS, {"version": "2.1.0"})
    assert proc.returncode == 1
    assert "no 'runs' list" in proc.stderr
    assert not out.exists()

    proc, out = run(tmp_path, PREVIOUS, _sarif([]), {"not a package": "1"})
    assert proc.returncode == 1
    assert "not name=version" in proc.stderr
    assert not out.exists()

    proc, out = run(tmp_path, PREVIOUS, _sarif([]), {})
    assert proc.returncode == 1
    assert "lists no packages" in proc.stderr
    assert not out.exists()
