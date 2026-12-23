#!/usr/bin/env python3
"""Write the release-notes section for image CVEs a release fixes.

Consumes two Docker Scout SARIF reports taken in the same run, one of the
previous release's image and one of the image being released, and the
package lock the released image is built from. Emits a Markdown section
listing the CVEs of the previous image that this release fixes.

Design notes
------------
* **"Fixed" is checked, not inferred from a scanner going quiet.** A CVE
  the new scan lacks is only a candidate. It is listed when the lock shows
  why it is gone: every package it was reported against is now at or past
  the version that fixes it, or is no longer in the image. A candidate the
  lock cannot explain is left out; a scanner's advisory data changing is
  not a fix.
* **Both scans come from one run.** Scout's advisory data changes between
  scans, so scanning both images minutes apart leaves the image as the only
  difference between them.
* **A CVE the new image is still reported for is not fixed**, whichever
  package it is now reported against. Wolfi puts a version in some package
  names, so a CVE can follow a package across a rename.
* **Only the distribution's packages are checked.** The lock lists apk
  packages, so a CVE reported against anything else cannot be verified
  here and is left out.
* **A version this script cannot order is not a fix.** The comparison
  reads the shapes Wolfi versions take and refuses the rest, so an
  unfamiliar version costs a row and never adds a wrong one.
* **Nothing to list is empty output**, so the caller can append the file
  unconditionally and a release that fixed nothing gains no section.
* **Missing or unparseable input is a hard error.** The caller treats that
  as "no section", never as "nothing was fixed".
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

from vuln_report import _SEVERITY_ORDER, ReportError, _table, parse_scout_sarif

HEADING = "### Image vulnerabilities fixed"
REMOVED = "removed"

_VERSION = re.compile(r"^(\d+(?:\.\d+)*)(?:_([a-z]+)(\d*))?-r(\d+)$")
_LOCK_LINE = re.compile(r"^([A-Za-z0-9+._-]+)=(\S+)$")


def parse_lock(path: Path) -> dict[str, str]:
    """Return ``{package: version}`` from a ``name=version`` package lock."""
    if not path.is_file():
        raise ReportError(f"package lock: {path} does not exist")
    packages: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = _LOCK_LINE.match(line)
        if not match:
            raise ReportError(
                f"package lock: {path} has a line that is not name=version"
            )
        packages[match.group(1)] = match.group(2)
    if not packages:
        raise ReportError(f"package lock: {path} lists no packages")
    return packages


def _version_key(version: str) -> tuple[tuple[int, ...], str, int, int] | None:
    """Split ``1.2.3[_tagN]-rN`` for ordering, or None for any other shape."""
    match = _VERSION.match(version)
    if not match:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    return numbers, match.group(2) or "", int(match.group(3) or 0), int(match.group(4))


def at_or_past(version: str, fixed: str) -> bool:
    """Whether ``version`` is ``fixed`` or newer, when that can be told.

    Two versions with the same numbers are ordered only when they carry the
    same suffix tag (``_git`` against ``_git``, or none against none): a
    pre-release tag sorts before the bare version and a snapshot tag does
    not, and this does not guess which a tag is.
    """
    if version == fixed:
        return True
    ours, theirs = _version_key(version), _version_key(fixed)
    if ours is None or theirs is None:
        return False
    if ours[0] != theirs[0]:
        return ours[0] > theirs[0]
    if ours[1] != theirs[1]:
        return False
    return ours[2:] >= theirs[2:]


def _outcome(row: dict[str, str], lock: dict[str, str]) -> str | None:
    """The lock's explanation for one result: a version, REMOVED, or None."""
    if row["type"] != "apk":
        return None
    now = lock.get(row["package"])
    if now is None:
        return REMOVED
    return now if at_or_past(now, row["fixed_in"]) else None


def fixed_rows(
    previous: list[dict[str, str]],
    current: list[dict[str, str]],
    lock: dict[str, str],
) -> tuple[list[dict[str, str]], int]:
    """Return one row per source package and update, and the CVEs fixed.

    A CVE counts only when the current scan lacks it and the lock explains
    every result the previous scan had for it.
    """
    still = {r["id"] for r in current}
    outcomes = [(r, _outcome(r, lock)) for r in previous if r["id"] not in still]
    unexplained = {r["id"] for r, outcome in outcomes if outcome is None}
    sources = {r["package"]: r["source"] for r in previous if r["source"]}

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row, outcome in outcomes:
        if row["id"] in unexplained or outcome is None:
            continue
        source = sources.get(row["package"], row["package"])
        group = grouped.setdefault(
            (source, row["installed"], outcome),
            {
                "package": source,
                "installed": row["installed"],
                "now": outcome,
                "severity": row["severity"],
                "ids": set(),
            },
        )
        group["ids"].add(row["id"])
        if _SEVERITY_ORDER.get(row["severity"], 9) < _SEVERITY_ORDER.get(
            group["severity"], 9
        ):
            group["severity"] = row["severity"]

    count = len({i for group in grouped.values() for i in group["ids"]})
    out = [
        {
            **group,
            "ids": ", ".join(f"`{i}`" for i in sorted(group["ids"])),
        }
        for group in grouped.values()
    ]
    out.sort(
        key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 9), r["package"], r["ids"])
    )
    return out, count


def build_section(rows: list[dict[str, str]], count: int, previous_version: str) -> str:
    """Render the section, or an empty string when nothing was fixed."""
    if not rows:
        return ""
    noun = "CVE" if count == 1 else "CVEs"
    verb = "affects" if count == 1 else "affect"
    parts = [
        HEADING,
        "",
        f"This release fixes {count} {noun} that {verb} the `{previous_version}` "
        "image.",
        "",
        _table(
            ["Package", "Updated", "Severity", "CVEs fixed"],
            [
                [
                    f"`{r['package']}`",
                    f"{r['installed']} → {r['now']}",
                    r["severity"],
                    r["ids"],
                ]
                for r in rows
            ],
        ),
        "",
        "Found by Docker Scout, which reports each of these for the "
        f"`{previous_version}` image and none for this one. The new versions are "
        "the ones this image is built from, and each is at or past the version "
        "that fixes its CVEs. Severity is the highest among a row's CVEs.",
    ]
    return "\n".join(parts) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--previous-sarif",
        type=Path,
        required=True,
        help="Scout SARIF of the previous release's image, all severities",
    )
    ap.add_argument(
        "--current-sarif",
        type=Path,
        required=True,
        help="Scout SARIF of the image being released, all severities",
    )
    ap.add_argument(
        "--lock",
        type=Path,
        required=True,
        help="name=version package lock the image being released is built from",
    )
    ap.add_argument(
        "--previous-version",
        required=True,
        help="version of the previous release, as its image is tagged",
    )
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    try:
        rows, count = fixed_rows(
            parse_scout_sarif(args.previous_sarif),
            parse_scout_sarif(args.current_sarif),
            parse_lock(args.lock),
        )
    except ReportError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    args.out.write_text(
        build_section(rows, count, args.previous_version), encoding="utf-8"
    )
    print(f"fixed: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
