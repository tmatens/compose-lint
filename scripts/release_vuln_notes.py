#!/usr/bin/env python3
"""Write the release-notes section for image CVEs a release no longer has.

Consumes two Docker Scout SARIF reports taken in the same run, one of the
previous release's image and one of the image being released, and emits a
Markdown section listing what the first is reported for and the second is
not.

Design notes
------------
* **Both scans come from one run.** Scout's advisory data changes between
  scans, so a result missing from a later scan of a newer image may be the
  data moving rather than the image. Scanning both images minutes apart
  leaves the image as the only difference.
* **The claim is what the scanner reports, not what was exploitable.** The
  section says a CVE is no longer reported. Whether compose-lint could be
  reached through it is a different question, and the section does not
  answer it.
* **A CVE is cleared only when the new image is not reported for it at
  all.** A CVE the new scan still reports, against a newer version of the
  package or against a second package the fix did not reach, is still
  present and is left out. Wolfi also puts a version in some package names,
  so matching on the package would list a CVE as cleared when the package
  was only renamed.
* **Nothing to list is empty output**, so the caller can append the file
  unconditionally and a release that cleared nothing gains no section.
* **Missing or unparseable input is a hard error.** The caller treats that
  as "no section", never as "nothing was fixed".
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vuln_report import (
    ReportError,
    _image_cve_count,
    _table,
    group_image_fixable,
    parse_scout_sarif,
)

HEADING = "### Image vulnerabilities no longer reported"


def no_longer_reported(
    previous: list[dict[str, str]], current: list[dict[str, str]]
) -> list[dict[str, str]]:
    """Return the previous scan's results for CVEs the current scan lacks."""
    still = {r["id"] for r in current}
    return [r for r in previous if r["id"] not in still]


def build_section(gone: list[dict[str, str]], previous_version: str) -> str:
    """Render the section, or an empty string when nothing was cleared."""
    if not gone:
        return ""
    count = _image_cve_count(gone)
    noun = "CVE" if count == 1 else "CVEs"
    parts = [
        HEADING,
        "",
        f"Docker Scout reports {count} {noun} for the `{previous_version}` image "
        "that it does not report for this one. Both images were scanned during "
        "this release, against the same advisory data.",
        "",
        _table(
            [
                "Package",
                f"Version in {previous_version}",
                "Fixed in",
                "Severity",
                "CVEs",
            ],
            [
                [
                    f"`{r['package']}`",
                    r["installed"],
                    r["fixed_in"],
                    r["severity"],
                    r["ids"],
                ]
                for r in group_image_fixable(gone)
            ],
        ),
        "",
        "One row per source package and fix; Severity is the highest among the "
        "row's CVEs. This lists what the scanner stopped reporting. It is not a "
        "statement that compose-lint was exploitable through any of them.",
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
        "--previous-version",
        required=True,
        help="version of the previous release, as its image is tagged",
    )
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    try:
        gone = no_longer_reported(
            parse_scout_sarif(args.previous_sarif),
            parse_scout_sarif(args.current_sarif),
        )
    except ReportError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    args.out.write_text(build_section(gone, args.previous_version), encoding="utf-8")
    print(f"no longer reported: {_image_cve_count(gone)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
