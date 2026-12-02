#!/usr/bin/env python3
"""Finish a refresh of the Wolfi package locks: changelog entry and summary.

``scripts/wolfi-lock.sh`` rewrites ``docker/wolfi-runtime.lock`` and
``docker/wolfi-build.lock``. A change to the runtime lock changes the
published image, and ``release-prep.yml`` refuses a release whose
``[Unreleased]`` section does not name the lock that ships
(``check_changelog_unreleased.py --base-image-since``). A refresh that left
the changelog alone would hand that edit to whoever cuts the release, so
this script makes it: the lock id already in ``[Unreleased]`` is replaced,
or the standard entry is added under ``### Changed``.

It also prints the packages that moved, as Markdown, for the PR body.

Usage::

    python3 scripts/wolfi_lock_bump.py --since HEAD [--github-output FILE]

Exit 0 when nothing moved, 1 when a lock moved (the changelog is then up to
date), 2 on an error.
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from check_changelog_unreleased import (  # noqa: E402
    ORDER,
    RUNTIME_LOCK,
    lock_id,
)

BUILD_LOCK = "docker/wolfi-build.lock"
CHANGELOG = "CHANGELOG.md"


def parse_lock(text: str) -> dict[str, str]:
    """``name=version`` lines as a mapping."""
    pins: dict[str, str] = {}
    for line in text.splitlines():
        if line.strip():
            name, _, version = line.partition("=")
            pins[name] = version
    return pins


def moved(old: str, new: str) -> list[tuple[str, str, str]]:
    """``(name, old version, new version)`` for every package that differs.

    A package on one side only has ``""`` for the other.
    """
    before, after = parse_lock(old), parse_lock(new)
    return [
        (name, before.get(name, ""), after.get(name, ""))
        for name in sorted(before.keys() | after.keys())
        if before.get(name) != after.get(name)
    ]


def summary(
    runtime: list[tuple[str, str, str]], build: list[tuple[str, str, str]]
) -> str:
    """The moved packages as Markdown tables, one per lock that changed."""
    parts: list[str] = []
    for title, rows in (("Runtime image", runtime), ("Build stage only", build)):
        if not rows:
            continue
        parts.append(f"**{title}**\n")
        parts.append("| Package | From | To |")
        parts.append("| --- | --- | --- |")
        parts.extend(
            f"| `{name}` | {old or 'added'} | {new or 'removed'} |"
            for name, old, new in rows
        )
        parts.append("")
    return "\n".join(parts)


def entry(new_id: str) -> str:
    """The standard ``[Unreleased]`` entry for a runtime lock."""
    return (
        "- **The packages in the published image are updated.** "
        f"`{RUNTIME_LOCK}` is now `{new_id}…`; its diff since the previous "
        "release lists each package that moved."
    )


def update_changelog(text: str, old_id: str, new_id: str) -> str:
    """Make ``[Unreleased]`` name ``new_id``.

    An entry that names ``old_id`` is rewritten in place, whatever its
    wording: the entry for the release that moved the base keeps its prose
    and only its lock id moves. With no such entry the standard one is added
    under ``### Changed``, which is created in its ordered place if absent.
    """
    lines = text.split("\n")
    start = next(
        (i for i, ln in enumerate(lines) if ln.startswith("## [Unreleased]")), None
    )
    if start is None:
        raise ValueError("no '## [Unreleased]' section in the changelog")
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )
    section = lines[start + 1 : end]
    if any(new_id in ln for ln in section):
        return text
    if any(old_id in ln for ln in section):
        section = [ln.replace(old_id, new_id) for ln in section]
        return "\n".join(lines[: start + 1] + section + lines[end:])

    headings = [
        (i, ln[4:].strip()) for i, ln in enumerate(section) if ln.startswith("### ")
    ]
    changed = next((i for i, name in headings if name == "Changed"), None)
    if changed is not None:
        following = next((i for i, _ in headings if i > changed), len(section))
        while following > changed + 1 and not section[following - 1].strip():
            following -= 1
        section[following:following] = [entry(new_id)]
    else:
        rank = ORDER.index("Changed")
        later = next((i for i, name in headings if name in ORDER[rank + 1 :]), None)
        block = ["### Changed", "", entry(new_id), ""]
        if later is None:
            while section and not section[-1].strip():
                section.pop()
            section += ["", *block]
        else:
            section[later:later] = block
        if section and section[0].strip():
            section.insert(0, "")
    return "\n".join(lines[: start + 1] + section + lines[end:])


def _git_show(ref: str, path: str) -> str:
    return subprocess.run(
        ["git", "show", f"{ref}:{path}"], check=True, capture_output=True, text=True
    ).stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--since", default="HEAD", help="ref holding the old locks")
    parser.add_argument("--github-output", type=pathlib.Path)
    args = parser.parse_args()

    try:
        old_runtime = _git_show(args.since, RUNTIME_LOCK)
        old_build = _git_show(args.since, BUILD_LOCK)
        new_runtime = pathlib.Path(RUNTIME_LOCK).read_text(encoding="utf-8")
        new_build = pathlib.Path(BUILD_LOCK).read_text(encoding="utf-8")
        runtime_rows = moved(old_runtime, new_runtime)
        runtime_names = {name for name, _, _ in runtime_rows}
        build_rows = [
            row for row in moved(old_build, new_build) if row[0] not in runtime_names
        ]
        if not runtime_rows and not build_rows:
            print("The locks are unchanged.")
            return 0
        if runtime_rows:
            changelog = pathlib.Path(CHANGELOG)
            changelog.write_text(
                update_changelog(
                    changelog.read_text(encoding="utf-8"),
                    lock_id(old_runtime),
                    lock_id(new_runtime),
                ),
                encoding="utf-8",
            )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    body = summary(runtime_rows, build_rows)
    print(body)
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as out:
            out.write(f"runtime={'true' if runtime_rows else 'false'}\n")
            out.write(f"summary<<WOLFI_LOCK_SUMMARY\n{body}\nWOLFI_LOCK_SUMMARY\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
