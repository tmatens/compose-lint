"""The list of coverage-gap conditions changes only on purpose.

``docs/compatibility.md`` "Coverage gaps are not findings" is the complete
list of what makes a run exit 2 for a part of a stack it could not see.
ADR-036 prices a change to it: a condition that is *added*, meaning a run
that exited 0 or 1 now exits 2, is a MINOR announced one release ahead as a
warning, because ``--fail-on`` cannot absorb it and a threshold-gated
pipeline goes red with no notice. Retiring one is a MINOR.

Nothing made anyone ask that question when the list changed. In 1.8.1 a
condition was added with no release announcing it (see the 2026-11-29
amendment to ADR-036). So the entries are pinned here. This test cannot tell
a new condition from a clarification; it makes whoever edits the list say
which it is, in the same change, by editing the pin.

It sees entries, not behaviour. A new *cause* under an entry that is already
here changes exit codes the same way and leaves this test green, so the pull
request template asks the question on every change as well.
"""

from __future__ import annotations

import re
from pathlib import Path

COMPATIBILITY = Path(__file__).parent.parent / "docs" / "compatibility.md"

_START = "### Coverage gaps are not findings"
_END = "Because a gap is not a finding"
_ENTRY = re.compile(r"^- \*\*(.+?)\*\*", re.MULTILINE | re.DOTALL)

# The conditions as the list names them. Editing this is the point: read the
# message in `test_the_list_is_the_pinned_one` first.
PINNED = (
    "An `include:` or cross-file `extends: {file: ...}` target that cannot be followed",
    "An included file that is not a Compose document compose-lint can read",
    "An `include:` entry whose `project_directory:` cannot be placed",
    "An `extends:` whose base cannot be found",
    "A `.env` Compose reads that compose-lint could not",
    "An `include:` entry's `env_file:` that could not be read",
    "A refused `COMPOSE_FILE` list",
    "A Compose file or `compose.override.yml` that is a symlink out of reach",
    "A `.env` or `compose.override.yml` that is a named pipe",
    "A document that reaches the 20,000-findings limit",
    "A value too long or too deep to interpolate",
    "A document whose interpolation would add more than 8 MiB",
    "A `!reset` or `!override` tag that could not be applied",
)

_ASK = """
The list of coverage-gap conditions in docs/compatibility.md changed.
Before editing PINNED in this file, decide which of these the change is
(ADR-036, decision 8 and its 2026-11-29 amendment), and say so in the PR:

  * A NEW condition: some run that exited 0 or 1 now exits 2.
    Post-1.0 this is a MINOR with a one-release runway. This release reports
    it as an `unread_input` warning that names the next MINOR and changes no
    exit code; the next MINOR makes it exit 2. If this PR already makes it
    exit 2, it is the second half and an earlier release must have carried
    the warning.

  * A RETIRED condition: a run that exited 2 for it no longer does.
    A MINOR, no runway.

  * A CLARIFICATION: the tool already behaved this way and the list is
    catching up, or an entry was reworded. No run changes its exit code.
    Any release.
"""


def _listed() -> list[str]:
    text = COMPATIBILITY.read_text(encoding="utf-8")
    section = text[text.index(_START) : text.index(_END)]
    return [" ".join(name.split()) for name in _ENTRY.findall(section)]


def test_the_list_can_be_read() -> None:
    # Guards the parse: a pattern that matched nothing would make the pin
    # below fail for the wrong reason, or a moved heading hide the list.
    listed = _listed()
    assert len(listed) >= 10
    assert len(set(listed)) == len(listed)
    text = COMPATIBILITY.read_text(encoding="utf-8")
    assert "This is the complete list of what raises one." in text


def test_the_list_is_the_pinned_one() -> None:
    listed = _listed()
    added = [name for name in listed if name not in PINNED]
    removed = [name for name in PINNED if name not in listed]
    detail = "".join(f"\n  + {name}" for name in added) + "".join(
        f"\n  - {name}" for name in removed
    )
    assert not added and not removed, _ASK + detail
    assert tuple(listed) == PINNED, "the entries were reordered; update PINNED"
