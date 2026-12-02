#!/usr/bin/env python3
"""Validate the shape of CHANGELOG.md's ``[Unreleased]`` section.

One definition, two call sites (#593):

- ci.yml's ``changelog-gate`` job runs it on every PR that touches
  CHANGELOG.md, so a duplicate, unknown, or out-of-order section is caught
  on the PR that introduces it — #590 landed ``### Known limitations`` on
  fully green CI and cost the first 0.19.0 release-prep dispatch, because
  this check only existed inside release-prep.yml's heredoc.
- release-prep.yml runs it with ``--require-content`` as the last line of
  defence before the section is renamed into the release. The emptiness
  rule stays dispatch-only: a PR that adds no user-facing entry is
  legitimate, an empty section at release time is not (0.17.0 nearly
  shipped blank notes).

release-prep.yml only *renames* ``[Unreleased]`` -> ``[X.Y.Z]``; it never
authors or reorders entries, so whatever shape the section is in is what
ships — in the GitHub Release notes too.

It also requires every ``### Security`` entry to record whether it got an
advisory, so the decision in .github/SECURITY.md is made on the PR that
fixes the defect rather than remembered at release time.

With ``--base-image-since <ref>`` (release-prep only) it also requires an
entry when ``docker/wolfi-runtime.lock``, the list of packages the published
image is made of, differs from the one at ``<ref>`` (#1234). A lock refresh
is a small PR of version bumps, so nothing else prompts an entry; six of the
nine releases that moved the base between 0.20.0 and 1.3.0 shipped without
one. It runs at dispatch only, because a refresh mid-cycle is not yet a
release.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import subprocess
import sys

# Keep a Changelog's order, with this repo's "Upgrading" preamble first and
# its "Known limitations" postscript last. Both are local conventions that
# predate this check: "Upgrading from 0.15.x"/"0.16.x" already shipped
# inside released sections, and "Known limitations" landed in #590. The
# versioned "Upgrading from X.Y.x" spelling is normalised to the bare key so
# the ordering comparison sees one heading, not an unknown one.
ORDER = [
    "Upgrading",
    "Added",
    "Changed",
    "Deprecated",
    "Removed",
    "Fixed",
    "Security",
    "Known limitations",
]


def _key(heading: str) -> str:
    if re.fullmatch(r"Upgrading(\s+from\s+.+)?", heading):
        return "Upgrading"
    return heading


def validate(text: str, *, require_content: bool) -> str | None:
    """Return an error message, or ``None`` when the section is well-formed."""
    lines = text.splitlines()
    start = next(
        (i for i, ln in enumerate(lines) if ln.startswith("## [Unreleased]")), None
    )
    if start is None:
        return "No '## [Unreleased]' section in CHANGELOG.md"
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )

    # A '###' inside a fenced block is sample text, not a section heading.
    headings: list[str] = []
    fenced = has_content = False
    for line in lines[start + 1 : end]:
        if re.match(r"^(```|~~~)", line.strip()):
            fenced = not fenced
        if not fenced and line.startswith("### "):
            headings.append(line[4:].strip())
            continue
        if line.strip():
            has_content = True

    if require_content and not has_content:
        return (
            "[Unreleased] is empty. release-prep only renames the header, so "
            "releasing now would ship a blank section and blank GitHub Release "
            "notes. Author the entries first — `git log v<PREV>..HEAD` lists "
            "what landed."
        )

    if dupes := sorted({h for h in headings if headings.count(h) > 1}):
        return (
            f"[Unreleased] has duplicate sections: {dupes}. Merge each pair "
            "into one, or the duplicates ship inside the release section."
        )

    if unknown := [h for h in headings if _key(h) not in ORDER]:
        return (
            f"[Unreleased] has unrecognised sections: {unknown}. "
            f"Expected some of {ORDER}."
        )

    indices = [ORDER.index(_key(h)) for h in headings]
    if indices != sorted(indices):
        expected = [h for h in ORDER if h in {_key(x) for x in headings}]
        return (
            f"[Unreleased] sections are out of order: {headings}. Expected: {expected}"
        )

    if undecided := _undecided_security_entries(lines[start + 1 : end]):
        return (
            f"[Unreleased] ### Security has {len(undecided)} entry(s) with no "
            "advisory decision. End each one with the advisory it fixes "
            "(`See GHSA-xxxx-xxxx-xxxx.`) or `No advisory:` and the reason, per "
            ".github/SECURITY.md. First one: " + repr(undecided[0][:80])
        )

    return None


_GHSA = re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}")


def _undecided_security_entries(section: list[str]) -> list[str]:
    """Top-level ``### Security`` bullets that record no advisory decision.

    Only ``[Unreleased]`` is passed in, so entries already released under the
    older convention are never re-judged. A bullet runs until the next
    top-level bullet or heading; its continuation lines count.
    """
    entries: list[str] = []
    inside = fenced = False
    for line in section:
        if re.match(r"^(```|~~~)", line.strip()):
            fenced = not fenced
        if fenced:
            continue
        if line.startswith("### "):
            inside = line[4:].strip() == "Security"
            continue
        if not inside:
            continue
        if line.startswith("- "):
            entries.append(line)
        elif entries and line.strip():
            entries[-1] += " " + line.strip()
    return [e for e in entries if not _GHSA.search(e) and "No advisory:" not in e]


RUNTIME_LOCK = "docker/wolfi-runtime.lock"


def lock_id(lock: str) -> str:
    """``sha256:`` plus the first eight hex digits of the lock's content."""
    return "sha256:" + hashlib.sha256(lock.encode("utf-8")).hexdigest()[:8]


def missing_image_packages_entry(
    text: str, lock: str, previous: str | None
) -> str | None:
    """Error when the image's packages moved since ``previous`` with no entry.

    ``previous`` is the lock at the last release, or ``None`` when that
    release had no lock (it was built on another base). The entry is matched
    on the current lock's ``lock_id``, so an entry written for an earlier
    refresh in the same cycle does not count for the one that ships.
    """
    if previous is not None and previous == lock:
        return None
    lines = text.splitlines()
    start = next(
        (i for i, ln in enumerate(lines) if ln.startswith("## [Unreleased]")), None
    )
    if start is None:
        return None  # validate() already reports this
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )
    short = lock_id(lock)
    if any(short in ln for ln in lines[start + 1 : end]):
        return None
    return (
        f"{RUNTIME_LOCK} changed since the last release, and [Unreleased] does "
        f"not mention {short}. It changes the published image, so add the "
        "standard entry under ### Changed in a PR and re-dispatch: '- **The "
        f"packages in the published image are updated.** `{RUNTIME_LOCK}` is now "
        f"`{short}…`; its diff since the previous release lists each package "
        "that moved.'"
    )


def _git_show(ref: str, path: str) -> str | None:
    """The file at ``ref``, or ``None`` when ``ref`` does not have it."""
    listed = subprocess.run(
        ["git", "ls-tree", "--name-only", ref, "--", path],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    if not listed.strip():
        return None
    return subprocess.run(
        ["git", "show", f"{ref}:{path}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        default="CHANGELOG.md",
        type=pathlib.Path,
        help="changelog to validate (default: CHANGELOG.md)",
    )
    parser.add_argument(
        "--require-content",
        action="store_true",
        help="also fail when [Unreleased] is empty (release-prep only)",
    )
    parser.add_argument(
        "--base-image-since",
        metavar="REF",
        help=f"also fail when {RUNTIME_LOCK} differs from the one at REF and "
        "[Unreleased] has no entry for it (release-prep only)",
    )
    args = parser.parse_args()

    text = args.file.read_text(encoding="utf-8")
    error = validate(text, require_content=args.require_content)
    if error is None and args.base_image_since:
        error = missing_image_packages_entry(
            text,
            pathlib.Path(RUNTIME_LOCK).read_text(encoding="utf-8"),
            _git_show(args.base_image_since, RUNTIME_LOCK),
        )
    if error is not None:
        print(f"::error::{error}")
        return 1
    print("[Unreleased] OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
