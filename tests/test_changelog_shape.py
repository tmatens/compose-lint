"""The [Unreleased] shape rules that gate PRs and release-prep (#593).

``scripts/check_changelog_unreleased.py`` is the single definition used by
both ci.yml's changelog-gate and release-prep.yml. These are the first
tests the shape rules have had: before extraction they lived in a workflow
heredoc, where verifying a change meant regex-extracting the script and
running it by hand against synthetic changelogs.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location(
    "check_changelog_unreleased",
    REPO_ROOT / "scripts" / "check_changelog_unreleased.py",
)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
validate = _mod.validate


def _doc(body: str) -> str:
    return f"# Changelog\n\n## [Unreleased]\n{body}\n## [0.19.0] - 2026-08-18\n"


def test_a_well_formed_section_passes() -> None:
    body = "\n### Added\n\n- a thing\n\n### Fixed\n\n- a fix\n"
    assert validate(_doc(body), require_content=True) is None


def test_the_real_changelog_passes() -> None:
    text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert validate(text, require_content=False) is None


def test_missing_unreleased_section_fails() -> None:
    error = validate("# Changelog\n\n## [0.19.0]\n", require_content=False)
    assert error is not None and "No '## [Unreleased]'" in error


def test_empty_section_fails_only_when_content_is_required() -> None:
    doc = _doc("\n")
    assert validate(doc, require_content=False) is None
    error = validate(doc, require_content=True)
    assert error is not None and "empty" in error


def test_duplicate_sections_fail() -> None:
    body = "\n### Fixed\n\n- one\n\n### Changed\n\n- two\n\n### Fixed\n\n- three\n"
    error = validate(_doc(body), require_content=True)
    assert error is not None and "duplicate" in error and "Fixed" in error


def test_an_unknown_heading_fails() -> None:
    # The 0.19.0 dispatch failure before #591 taught the vocabulary; an
    # actually-unknown heading must still be refused.
    body = "\n### Awesome stuff\n\n- a thing\n"
    error = validate(_doc(body), require_content=True)
    assert error is not None and "unrecognised" in error


def test_known_limitations_is_recognised_and_ordered_last() -> None:
    body = "\n### Fixed\n\n- a fix\n\n### Known limitations\n\n- an edge\n"
    assert validate(_doc(body), require_content=True) is None


def test_out_of_order_sections_fail() -> None:
    body = "\n### Fixed\n\n- a fix\n\n### Added\n\n- a thing\n"
    error = validate(_doc(body), require_content=True)
    assert error is not None and "out of order" in error


def test_versioned_upgrading_heading_is_normalised() -> None:
    body = "\n### Upgrading from 0.18.x\n\n- do this\n\n### Added\n\n- a thing\n"
    assert validate(_doc(body), require_content=True) is None


def test_a_heading_inside_a_fenced_block_is_ignored() -> None:
    body = "\n### Added\n\n- a thing\n\n```markdown\n### Bogus\n```\n"
    assert validate(_doc(body), require_content=True) is None


# --- Every Security entry records an advisory decision --------------------


def test_a_security_entry_citing_an_advisory_passes() -> None:
    body = (
        "\n### Security\n\n"
        "- **A thing.** Detail\n  over two lines. See GHSA-6wcv-rj3c-mhv3.\n"
    )
    assert validate(_doc(body), require_content=True) is None


def test_a_security_entry_with_a_no_advisory_reason_passes() -> None:
    body = (
        "\n### Security\n\n"
        "- Pinned a dev dependency. No advisory: dev-only, never shipped.\n"
    )
    assert validate(_doc(body), require_content=True) is None


def test_a_security_entry_with_no_decision_fails() -> None:
    body = (
        "\n### Security\n\n"
        "- Decided. No advisory: hardening.\n"
        "- **Undecided.** Refuses a symlink out of the project.\n"
    )
    error = validate(_doc(body), require_content=True)
    assert error is not None
    assert "1 entry(s)" in error
    assert "Undecided" in error


def test_a_malformed_ghsa_id_does_not_count() -> None:
    body = "\n### Security\n\n- A fix. See GHSA-TODO.\n"
    assert validate(_doc(body), require_content=True) is not None


def test_entries_in_other_sections_need_no_decision() -> None:
    body = "\n### Fixed\n\n- A crafted file could pass with a finding missing.\n"
    assert validate(_doc(body), require_content=True) is None


def test_released_security_entries_are_not_re_judged() -> None:
    text = (
        "# Changelog\n\n## [Unreleased]\n\n"
        "## [0.19.0] - 2026-08-18\n\n### Security\n\n- An old entry, no decision.\n"
    )
    assert validate(text, require_content=False) is None


# --- A change to the image's packages since the last release has an entry
# (#1234) -----

missing_image_packages_entry = _mod.missing_image_packages_entry
lock_id = _mod.lock_id

_OLD_LOCK = "glibc-2.44=2.44-r31\npython-3.15=3.15.2-r0\n"
_NEW_LOCK = "glibc-2.44=2.44-r32\npython-3.15=3.15.2-r0\n"


def _entry(lock: str) -> str:
    return (
        "\n### Changed\n\n- **The packages in the published image are updated.**\n"
        f"  `docker/wolfi-runtime.lock` is now `{lock_id(lock)}…`; its diff since\n"
        "  the previous release lists each package that moved.\n"
    )


def test_the_real_dockerfile_installs_from_the_runtime_lock() -> None:
    text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert _mod.RUNTIME_LOCK in text
    assert (REPO_ROOT / _mod.RUNTIME_LOCK).read_text(encoding="utf-8").strip()


def test_an_unchanged_lock_needs_no_entry() -> None:
    doc = _doc("\n### Fixed\n\n- a fix\n")
    assert missing_image_packages_entry(doc, _OLD_LOCK, _OLD_LOCK) is None


def test_a_refresh_with_no_entry_fails_and_names_the_lock() -> None:
    doc = _doc("\n### Fixed\n\n- a fix\n")
    error = missing_image_packages_entry(doc, _NEW_LOCK, _OLD_LOCK)
    assert error is not None
    assert lock_id(_NEW_LOCK) in error and "docker/wolfi-runtime.lock" in error


def test_a_refresh_with_the_standard_entry_passes() -> None:
    doc = _doc(_entry(_NEW_LOCK))
    assert missing_image_packages_entry(doc, _NEW_LOCK, _OLD_LOCK) is None


def test_an_entry_for_an_earlier_refresh_does_not_count() -> None:
    # Two refreshes in one cycle: an entry written after the first is stale
    # once the second lands, and the release ships the second.
    newer = _NEW_LOCK.replace("r32", "r33")
    doc = _doc(_entry(_NEW_LOCK))
    assert missing_image_packages_entry(doc, newer, _OLD_LOCK)


def test_an_entry_in_a_released_section_does_not_count() -> None:
    text = (
        "# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- a fix\n\n"
        f"## [1.3.0] - 2026-11-10\n{_entry(_NEW_LOCK)}"
    )
    assert missing_image_packages_entry(text, _NEW_LOCK, _OLD_LOCK)


def test_a_release_with_no_earlier_lock_needs_an_entry() -> None:
    # The first release on this base: the previous tag has no lock at all.
    doc = _doc("\n### Fixed\n\n- a fix\n")
    assert missing_image_packages_entry(doc, _NEW_LOCK, None)
    assert (
        missing_image_packages_entry(_doc(_entry(_NEW_LOCK)), _NEW_LOCK, None) is None
    )


def test_the_suggested_entry_satisfies_the_check() -> None:
    doc = _doc("\n### Fixed\n\n- a fix\n")
    error = missing_image_packages_entry(doc, _NEW_LOCK, _OLD_LOCK)
    assert error is not None
    suggested = error.split("'")[1]
    fixed = _doc(f"\n### Changed\n\n{suggested}\n")
    assert missing_image_packages_entry(fixed, _NEW_LOCK, _OLD_LOCK) is None
