"""Tests for the release-notes image section (scripts/release_vuln_notes.py).

Runs the actual script as a subprocess — the same entry point the release
workflow invokes — over synthetic Docker Scout payloads.

Two failures matter most. Listing a CVE the new image still has would be a
false claim in published release notes, and a broken scan rendered as an
empty section would read as "nothing was fixed".
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "release_vuln_notes.py"

SCORES = {"CVE-2026-0011": "5.0", "CVE-2026-0012": "7.5", "CVE-2026-0013": "4.3"}


def _result(cve: str, name: str, version: str, source: str, fixed: str) -> list[object]:
    """One CVE in one installed package, under the identifiers Scout lists."""
    base = f"pkg:apk/wolfi/{name}@{version}?arch=x86_64"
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


def run(
    tmp_path: Path, previous: object | None, current: object | None
) -> tuple[subprocess.CompletedProcess[str], Path]:
    out = tmp_path / "section.md"
    paths = []
    for name, payload in (("previous", previous), ("current", current)):
        path = tmp_path / f"{name}.sarif"
        if payload is not None:
            path.write_text(json.dumps(payload), "utf-8")
        paths.append(path)
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--previous-sarif",
        str(paths[0]),
        "--current-sarif",
        str(paths[1]),
        "--previous-version",
        "1.2.3",
        "--out",
        str(out),
    ]
    return subprocess.run(cmd, capture_output=True, text=True), out


PREVIOUS = _sarif(
    [
        *_result("CVE-2026-0011", "glibc-2.44", "2.44-r33", "glibc-2.44", "2.44-r34"),
        *_result("CVE-2026-0012", "glibc-2.44", "2.44-r33", "glibc-2.44", "2.44-r34"),
        *_result(
            "CVE-2026-0012", "ld-linux-2.44", "2.44-r33", "glibc-2.44", "2.44-r34"
        ),
        *_result(
            "CVE-2026-0013", "python-3.15", "3.15.3-r0", "python-3.15", "3.15.3-r1"
        ),
    ]
)


def test_cleared_cves_are_listed_by_source_package(tmp_path: Path) -> None:
    proc, out = run(tmp_path, PREVIOUS, _sarif([]))
    assert proc.returncode == 0, proc.stderr
    section = out.read_text("utf-8")

    assert section.startswith("### Image vulnerabilities no longer reported\n")
    assert "reports 3 CVEs for the `1.2.3` image" in section
    rows = [line for line in section.splitlines() if line.startswith("| `")]
    assert rows == [
        "| `glibc-2.44` | 2.44-r33 | 2.44-r34 | high "
        "| `CVE-2026-0011`, `CVE-2026-0012` |",
        "| `python-3.15` | 3.15.3-r0 | 3.15.3-r1 | medium | `CVE-2026-0013` |",
    ]
    assert "no longer reported: 3" in proc.stdout


def test_a_cve_the_new_image_still_has_is_left_out(tmp_path: Path) -> None:
    # 0013 is unchanged. 0012 is fixed in glibc but still reported for
    # ld-linux. 0011 is reported against a package whose name moved with its
    # version. None of the three is cleared.
    current = _sarif(
        [
            *_result("CVE-2026-0011", "glibc-2.45", "2.45-r0", "glibc-2.45", "2.45-r1"),
            *_result(
                "CVE-2026-0012", "ld-linux-2.44", "2.44-r33", "glibc-2.44", "2.44-r34"
            ),
            *_result(
                "CVE-2026-0013", "python-3.15", "3.15.3-r0", "python-3.15", "3.15.3-r1"
            ),
        ]
    )
    proc, out = run(tmp_path, PREVIOUS, current)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text("utf-8") == ""
    assert "no longer reported: 0" in proc.stdout


def test_only_the_cleared_cve_is_listed(tmp_path: Path) -> None:
    current = _sarif(
        [
            *_result(
                "CVE-2026-0012", "glibc-2.44", "2.44-r33", "glibc-2.44", "2.44-r34"
            ),
            *_result(
                "CVE-2026-0013", "python-3.15", "3.15.3-r0", "python-3.15", "3.15.3-r1"
            ),
        ]
    )
    proc, out = run(tmp_path, PREVIOUS, current)
    assert proc.returncode == 0, proc.stderr
    section = out.read_text("utf-8")
    assert "reports 1 CVE for the `1.2.3` image" in section
    rows = [line for line in section.splitlines() if line.startswith("| `")]
    assert rows == ["| `glibc-2.44` | 2.44-r33 | 2.44-r34 | medium | `CVE-2026-0011` |"]


def test_a_cve_new_in_this_release_is_not_mentioned(tmp_path: Path) -> None:
    current = _sarif(
        _result("CVE-2026-0013", "python-3.15", "3.15.3-r0", "python-3.15", "—")
    )
    proc, out = run(tmp_path, _sarif([]), current)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text("utf-8") == ""


def test_a_missing_scan_fails_and_writes_nothing(tmp_path: Path) -> None:
    # A scan that did not run is not "nothing was fixed".
    for previous, current in ((None, _sarif([])), (PREVIOUS, None)):
        proc, out = run(tmp_path, previous, current)
        assert proc.returncode == 1
        assert "does not exist" in proc.stderr
        assert not out.exists()
        for path in tmp_path.glob("*.sarif"):
            path.unlink()


def test_a_malformed_scan_fails_and_writes_nothing(tmp_path: Path) -> None:
    proc, out = run(tmp_path, PREVIOUS, {"version": "2.1.0"})
    assert proc.returncode == 1
    assert "no 'runs' list" in proc.stderr
    assert not out.exists()
