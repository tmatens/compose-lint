"""Capability and ``security_opt`` values: every spelling, from two tables.

Threat-model row #3 (``docs/ASSURANCE.md``) puts "alternate-form constructs" in
scope. A capability can be written bare, with a ``CAP_`` prefix and in either
case; a ``security_opt`` entry takes ``:`` or ``=`` as its separator, a boolean
in several spellings, and a position in a list where the last entry for a key
wins (#884). Each capability is one row in ``CAPABILITIES`` and each
``security_opt`` value one row in ``PROFILES``; the generators derive every
spelling from a row, so a new row is covered by every generator and a new
generator covers every row (#1022). ``tests/test_CL0016_spellings.py`` is the
model.

This file checks that the linter treats equivalent inputs equivalently. Whether
two spellings *are* equivalent to Docker is the premise checks' job, and a
generator is added only once a premise check or a recorded measurement shows the
spelling reaches the same object. The spellings below were candidates and have
no generator, because nothing in the repo records what Docker does with them:

- whitespace around a ``security_opt`` separator, or around a capability name;
- an uppercase ``SECCOMP``, ``APPARMOR`` or ``LABEL`` key;
- a mixed-case capability name (``Cap_Net_Admin``);
- one capability in both ``cap_add`` and ``cap_drop``.

Three kinds of row assert something other than an equivalence:

- A spelling Docker refuses. ``CAP_ALL`` on ``cap_add`` is not flagged (Docker
  29.1.3: ``invalid CapAdd: unknown capability: "CAP_ALL"``), while on
  ``cap_drop`` it is read as ``ALL`` so that the two keys agree about a
  spelling. ``no-new-privileges:yes`` is refused too (``invalid
  --security-opt 2``) and is read as not setting the flag. No such file
  starts, so no reading is a finding about a running service.
- A spelling the rule and the daemon disagree on, as a strict xfail
  (``rule_disagrees``): an uppercase ``NO-NEW-PRIVILEGES`` key is read as the
  flag while the daemon refuses it (#1020).
- A construct written twice. Each entry is its own finding on its own line,
  because ``fix`` and a reader both need every line that has to change; the
  entries share one evidence value, so SARIF gives them one fingerprint and
  one alert (ADR-024).

The tables are also the single source the rules are checked against: the six
``cap_add`` member tables and the disabled-profile set must agree with them.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from compose_lint._yaml_edit import DISABLED_SECURITY_PROFILES
from compose_lint.engine import run_rules
from compose_lint.formatters.sarif import _partial_fingerprints
from compose_lint.parser import loads
from compose_lint.rules.CL0011_dangerous_cap_add import STRONG_CAPS
from compose_lint.rules.CL0024_host_exec_cap_add import HOST_EXEC_CAPS
from compose_lint.rules.CL0027_lesser_cap_add import LESSER_CAPS
from compose_lint.rules.CL0028_host_reach_cap_add import HOST_REACH_CAPS
from compose_lint.rules.CL0029_host_availability_cap_add import (
    HOST_AVAILABILITY_CAPS,
)
from compose_lint.rules.CL0030_host_disclosure_cap_add import HOST_DISCLOSURE_CAPS

if TYPE_CHECKING:
    from collections.abc import Callable

    from _pytest.mark import ParameterSet

    from compose_lint.models import Finding

RULE_PAGE_CL0009 = Path(__file__).parent.parent / "docs" / "rules" / "CL-0009.md"

_CAP_ADD_MEMBERS: dict[str, dict[str, str]] = {
    "CL-0011": STRONG_CAPS,
    "CL-0024": HOST_EXEC_CAPS,
    "CL-0027": LESSER_CAPS,
    "CL-0028": HOST_REACH_CAPS,
    "CL-0029": HOST_AVAILABILITY_CAPS,
    "CL-0030": HOST_DISCLOSURE_CAPS,
}
_CAP_ADD = tuple(_CAP_ADD_MEMBERS)
_CAP_DROP = ("CL-0006",)
_PROFILE = ("CL-0009",)
_NO_NEW_PRIVILEGES = ("CL-0003",)


def _findings(rule_ids: tuple[str, ...], body: str) -> list[Finding]:
    """What a run reports for ``rule_ids`` on one service.

    Through the engine rather than each rule's ``check``, so a case fails
    whether a rule or the engine changes how many findings a list raises.
    """
    data, lines = loads(f"services:\n  app:\n    image: busybox:1.37\n{body}")
    return [f for f in run_rules(data, lines) if f.rule_id in rule_ids]


def _check(rule_ids: tuple[str, ...], body: str) -> list[tuple[str, str | None]]:
    """``(rule id, evidence)`` for each finding ``rule_ids`` raise on one service."""
    return [(f.rule_id, f.evidence) for f in _findings(rule_ids, body)]


def _block(entries: tuple[str, ...]) -> str:
    return "".join(f'\n      - "{entry}"' for entry in entries) + "\n"


def _flow(entries: tuple[str, ...]) -> str:
    return "[" + ", ".join(f'"{entry}"' for entry in entries) + "]\n"


def _assert_one_alert_and_a_line_each(found: list[Finding], *, block: bool) -> None:
    """Findings for one construct share a fingerprint and each name a line.

    One fingerprint is one alert in code scanning (ADR-024). A block sequence
    puts each entry on its own line, and every finding must point at its own,
    so that ``fix`` and a reader are told each line that has to change.
    """
    digests = {
        _partial_fingerprints("compose.yml", f)["composeLintFinding/v2"] for f in found
    }
    assert len(digests) <= 1
    if block:
        assert len({f.line for f in found}) == len(found)


# === Capabilities ================================================================


@dataclass(frozen=True)
class Capability:
    # The bare uppercase name, which is also the evidence a finding carries.
    name: str
    # Exactly one of these two. ``flagged_by`` is the ``cap_add`` rule whose
    # member table holds the name.
    flagged_by: str | None = None
    unclaimed_because: str | None = None
    # Docker accepts the ``CAP_`` prefix for every real capability name. A row
    # with this set is the exception, and its prefixed spellings must not be
    # flagged on ``cap_add``.
    prefix_refused_because: str | None = None

    @property
    def flagged(self) -> bool:
        return self.flagged_by is not None


_DEFAULT_SET = "in Docker's default set, so adding it changes nothing (#492)"

CAPABILITIES: tuple[Capability, ...] = (
    # --- CL-0024: host code execution ----------------------------------------
    Capability(
        "ALL",
        flagged_by="CL-0024",
        prefix_refused_because="Docker special-cases ALL before it strips the "
        'prefix: invalid CapAdd: unknown capability: "CAP_ALL" (29.1.3)',
    ),
    Capability("SYS_ADMIN", flagged_by="CL-0024"),
    Capability("SYS_MODULE", flagged_by="CL-0024"),
    Capability("SYS_RAWIO", flagged_by="CL-0024"),
    # --- CL-0011 --------------------------------------------------------------
    Capability("NET_ADMIN", flagged_by="CL-0011"),
    Capability("BPF", flagged_by="CL-0011"),
    Capability("SYS_BOOT", flagged_by="CL-0011"),
    # --- CL-0028: host reach --------------------------------------------------
    Capability("PERFMON", flagged_by="CL-0028"),
    Capability("SYS_TIME", flagged_by="CL-0028"),
    # --- CL-0029: host availability ------------------------------------------
    Capability("SYS_NICE", flagged_by="CL-0029"),
    Capability("IPC_LOCK", flagged_by="CL-0029"),
    Capability("LEASE", flagged_by="CL-0029"),
    # --- CL-0030: host disclosure --------------------------------------------
    Capability("SYSLOG", flagged_by="CL-0030"),
    # --- CL-0027 --------------------------------------------------------------
    Capability("SYS_PTRACE", flagged_by="CL-0027"),
    Capability("DAC_READ_SEARCH", flagged_by="CL-0027"),
    # --- Capabilities no rule claims on cap_add ------------------------------
    Capability("MKNOD", unclaimed_because=_DEFAULT_SET),
    Capability("SYS_CHROOT", unclaimed_because=_DEFAULT_SET),
    Capability("DAC_OVERRIDE", unclaimed_because=_DEFAULT_SET),
    Capability("CHOWN", unclaimed_because="safe: named so on the CL-0011 page"),
    Capability(
        "NET_BIND_SERVICE", unclaimed_because="safe: named so on the CL-0011 page"
    ),
)

# Names next to a flagged one that are no capability, or a different one. They
# keep a member match from being loosened into a prefix or substring match.
NEAR_MISS_CAPABILITIES = (
    "NET",
    "ADMIN",
    "SYS",
    "SYS_ADMINS",
    "NET_ADMINISTRATOR",
    "SYSADMIN",
    "SYS-ADMIN",
    "CAP_",
    "CAPSYS_ADMIN",
    "CAP_CAP_SYS_ADMIN",
    "ALLOW",
    "AL",
    "NET_RAW",
    "NET_BROADCAST",
    "SYS_TTY_CONFIG",
    "BPF_ADMIN",
)


@dataclass(frozen=True)
class CapSpelling:
    case: str
    cap_add: tuple[str, ...]
    # How many findings the six ``cap_add`` rules must report, each carrying
    # the row's rule and bare name.
    findings: int


def _spelled(cap: Capability) -> list[tuple[str, bool]]:
    """Each spelling of the name, and whether Docker accepts it on ``cap_add``."""
    accepted = cap.prefix_refused_because is None
    return [
        (cap.name, True),
        (cap.name.lower(), True),
        (f"CAP_{cap.name}", accepted),
        (f"cap_{cap.name.lower()}", accepted),
    ]


def _cap_single(cap: Capability) -> list[CapSpelling]:
    return [
        CapSpelling(written, (written,), findings=int(cap.flagged and accepted))
        for written, accepted in _spelled(cap)
    ]


def _cap_written_twice(cap: Capability) -> list[CapSpelling]:
    """One capability entered twice: a finding per entry, one evidence value."""
    accepted = [written for written, ok in _spelled(cap) if ok]
    pairs = [
        (cap.name, cap.name),
        *zip(accepted, accepted[1:] + accepted[:1], strict=True),
    ]
    return [
        CapSpelling(
            f"{first} and {second}",
            (first, second),
            findings=2 if cap.flagged else 0,
        )
        for first, second in dict.fromkeys(pairs)
    ]


def _cap_beside_another(cap: Capability) -> list[CapSpelling]:
    """A neighbour in the list changes nothing about this entry."""
    return [
        CapSpelling(
            f"{written} after CHOWN", ("CHOWN", written), findings=int(cap.flagged)
        )
        for written in (cap.name, f"cap_{cap.name.lower()}")
        if cap.prefix_refused_because is None or written == cap.name
    ]


CAP_GENERATORS: tuple[Callable[[Capability], list[CapSpelling]], ...] = (
    _cap_single,
    _cap_written_twice,
    _cap_beside_another,
)


def _cap_cases() -> list[ParameterSet]:
    return [
        pytest.param(cap, spelling, id=f"{cap.name} | {spelling.case}")
        for cap in CAPABILITIES
        for generate in CAP_GENERATORS
        for spelling in generate(cap)
    ]


@pytest.mark.parametrize(("cap", "spelling"), _cap_cases())
def test_every_cap_add_spelling_is_graded_like_its_capability(
    cap: Capability, spelling: CapSpelling
) -> None:
    """Checked against all six rules, so a second rule claiming it also fails."""
    for written in (_flow, _block):
        found = _findings(_CAP_ADD, f"    cap_add: {written(spelling.cap_add)}")
        assert [(f.rule_id, f.evidence) for f in found] == (
            [(cap.flagged_by, cap.name)] * spelling.findings
        )
        _assert_one_alert_and_a_line_each(found, block=written is _block)


@pytest.mark.parametrize("name", NEAR_MISS_CAPABILITIES)
def test_near_miss_capability_names_are_not_flagged(name: str) -> None:
    for written in (name, name.lower()):
        assert _check(_CAP_ADD, f'    cap_add: ["{written}"]\n') == []


@pytest.mark.parametrize("cap", CAPABILITIES, ids=lambda cap: cap.name)
def test_cap_drop_reads_every_spelling_of_a_capability_alike(cap: Capability) -> None:
    """CL-0006 is quiet for ``ALL`` and for nothing else, however it is spelled.

    The prefixed ``ALL`` is included: Docker refuses it, and the rule reads it
    as ``ALL`` so that ``cap_drop`` and ``cap_add`` normalise a name the same
    way (``TestCapDropNormalisation`` in ``tests/test_CL0006.py``).
    """
    for written, _ in _spelled(cap):
        found = _check(_CAP_DROP, f'    cap_drop: ["{written}"]\n')
        assert (found == []) == (cap.name == "ALL"), written
        beside = _check(_CAP_DROP, f'    cap_drop: ["CHOWN", "{written}"]\n')
        assert (beside == []) == (cap.name == "ALL"), written


@pytest.mark.parametrize("name", NEAR_MISS_CAPABILITIES)
def test_near_miss_names_do_not_count_as_dropping_everything(name: str) -> None:
    for written in (name, name.lower()):
        assert len(_check(_CAP_DROP, f'    cap_drop: ["{written}"]\n')) == 1


# --- The capability table is the single source -----------------------------------


def test_every_capability_row_is_well_formed() -> None:
    names = [cap.name for cap in CAPABILITIES]
    assert len(names) == len(set(names))
    for cap in CAPABILITIES:
        assert cap.flagged != (cap.unclaimed_because is not None), cap.name
        assert cap.name == cap.name.upper().removeprefix("CAP_"), cap.name


def test_the_flagged_rows_are_the_member_tables() -> None:
    for rule_id, members in _CAP_ADD_MEMBERS.items():
        rows = {cap.name for cap in CAPABILITIES if cap.flagged_by == rule_id}
        assert rows == set(members), rule_id
    assert {cap.flagged_by for cap in CAPABILITIES if cap.flagged} == set(
        _CAP_ADD_MEMBERS
    )


# === security_opt ================================================================


@dataclass(frozen=True)
class Profile:
    """A ``security_opt`` value CL-0009 flags, and a value that restores it."""

    key: str
    disabled: str
    # A value for the same key that turns the confinement back on.
    restored: str
    # Docker keeps the last entry for the key (#884). False for ``label``,
    # whose entries accumulate, so a disable is in force wherever it sits.
    last_wins: bool


PROFILES: tuple[Profile, ...] = (
    Profile("seccomp", "unconfined", "builtin", last_wins=True),
    Profile("apparmor", "unconfined", "docker-default", last_wins=True),
    Profile("label", "disable", "type:container_t", last_wins=False),
)

SEPARATORS = (":", "=")

# Entries next to a flagged one that are not it: another profile or label for
# the key, which leaves the confinement on, and fragments of a flagged entry,
# which name no option at all.
NEAR_MISS_SECURITY_OPTS = (
    "seccomp:builtin",
    "seccomp:./profile.json",
    "seccomp:unconfined.json",
    "seccomp:./unconfined",
    "apparmor:docker-default",
    "apparmor:unconfined-profile",
    "label:user:system_u",
    "label:type:container_t",
    "unconfined",
    "disable",
    "seccomp",
    "apparmor",
    "label",
)

# Values that weaken confinement and that CL-0009 deliberately does not grade.
# Each is a recorded decision on the rule page, so a row here is not a claim
# that the value is harmless: it fails the day the rule starts grading one,
# and the page has to change with it.
NOT_GRADED_SECURITY_OPTS = {
    "label:type:spc_t": "functionally similar to label:disable, but out of "
    "scope: grading it needs SELinux knowledge of type transitions, and no "
    "corpus file uses it",
    "systempaths=unconfined": "a demand decision (#993): one corpus service "
    "uses it, already flagged by CL-0024",
    "writable-cgroups=true": "a demand decision (#993): no corpus file uses it",
}


@dataclass(frozen=True)
class OptSpelling:
    case: str
    security_opt: tuple[str, ...]
    # How many CL-0009 findings the list must raise for the row's key.
    findings: int


def _opt_single(profile: Profile) -> list[OptSpelling]:
    return [
        OptSpelling(entry, (entry,), findings=1)
        for sep in SEPARATORS
        for entry in [f"{profile.key}{sep}{profile.disabled}"]
    ]


def _opt_ordering(profile: Profile) -> list[OptSpelling]:
    """A disable beside a restoring entry for the same key, in both orders."""
    spellings = []
    for sep in SEPARATORS:
        off = f"{profile.key}{sep}{profile.disabled}"
        on = f"{profile.key}{sep}{profile.restored}"
        spellings.append(OptSpelling(f"{on} then {off}", (on, off), findings=1))
        spellings.append(
            OptSpelling(
                f"{off} then {on}",
                (off, on),
                findings=0 if profile.last_wins else 1,
            )
        )
    return spellings


def _opt_beside_other_keys(profile: Profile) -> list[OptSpelling]:
    """Another key's entry, before or after, overrides nothing.

    That includes every other row's restoring value: each key keeps its own
    last entry.
    """
    off = f"{profile.key}:{profile.disabled}"
    others = ["no-new-privileges:true"] + [
        f"{row.key}:{row.restored}" for row in PROFILES if row is not profile
    ]
    spellings = []
    for other in others:
        spellings.append(OptSpelling(f"{off} then {other}", (off, other), findings=1))
        spellings.append(OptSpelling(f"{other} then {off}", (other, off), findings=1))
    return spellings


def _opt_written_twice(profile: Profile) -> list[OptSpelling]:
    """One disable entered twice: a finding per entry, one evidence value.

    Each is flagged because removing only the last would promote the one
    before it (the CL-0009 page).
    """
    colon, equals = (f"{profile.key}{sep}{profile.disabled}" for sep in SEPARATORS)
    return [
        OptSpelling(f"{first} and {second}", (first, second), findings=2)
        for first, second in ((colon, colon), (colon, equals), (equals, colon))
    ]


OPT_GENERATORS: tuple[Callable[[Profile], list[OptSpelling]], ...] = (
    _opt_single,
    _opt_ordering,
    _opt_beside_other_keys,
    _opt_written_twice,
)


def _opt_cases() -> list[ParameterSet]:
    return [
        pytest.param(profile, spelling, id=f"{profile.key} | {spelling.case}")
        for profile in PROFILES
        for generate in OPT_GENERATORS
        for spelling in generate(profile)
    ]


@pytest.mark.parametrize(("profile", "spelling"), _opt_cases())
def test_every_security_opt_spelling_is_graded_like_its_profile(
    profile: Profile, spelling: OptSpelling
) -> None:
    for written in (_flow, _block):
        found = _findings(
            _PROFILE, f"    security_opt: {written(spelling.security_opt)}"
        )
        assert [(f.rule_id, f.evidence) for f in found] == (
            [("CL-0009", profile.key)] * spelling.findings
        )
        _assert_one_alert_and_a_line_each(found, block=written is _block)


@pytest.mark.parametrize("entry", NEAR_MISS_SECURITY_OPTS)
def test_near_miss_security_opts_are_not_flagged(entry: str) -> None:
    assert _check(_PROFILE, f'    security_opt: ["{entry}"]\n') == []


@pytest.mark.parametrize("entry", sorted(NOT_GRADED_SECURITY_OPTS))
def test_values_the_rule_does_not_grade_are_named_on_its_page(entry: str) -> None:
    assert _check(_PROFILE, f'    security_opt: ["{entry}"]\n') == []
    assert f"`{entry}`" in RULE_PAGE_CL0009.read_text(encoding="utf-8")


def test_the_profile_rows_are_the_disabled_profile_set() -> None:
    assert {f"{p.key}:{p.disabled}" for p in PROFILES} == DISABLED_SECURITY_PROFILES


# --- no-new-privileges -----------------------------------------------------------
#
# CL-0003 is the inverse predicate: it fires unless the flag is in force. A
# spelling here is graded by whether it sets the flag, so ``sets`` is True for a
# list the rule must stay quiet on.

_NNP = "no-new-privileges"
# Docker parses the value with strconv.ParseBool (#884); these are its spellings.
_TRUE = ("1", "t", "T", "TRUE", "true", "True")
_FALSE = ("0", "f", "F", "FALSE", "false", "False")
# Not a ParseBool spelling, so the daemon refuses the entry (invalid
# --security-opt 2). The rule reads it as not setting the flag
# (tests/test_effective_state.py).
_NOT_A_BOOLEAN = ("yes",)


@dataclass(frozen=True)
class NnpSpelling:
    case: str
    security_opt: tuple[str, ...]
    sets: bool
    rule_disagrees: str | None = None


_REFUSED_KEY = (
    "the daemon refuses an uppercase key (invalid --security-opt 2), and the "
    "rule folds case and reads it as the flag (#1020)"
)


def _nnp_spellings() -> list[NnpSpelling]:
    spellings = [NnpSpelling(_NNP, (_NNP,), sets=True)]
    for sep in SEPARATORS:
        for value, sets in (
            *((v, True) for v in _TRUE),
            *((v, False) for v in (*_FALSE, *_NOT_A_BOOLEAN)),
        ):
            entry = f"{_NNP}{sep}{value}"
            spellings.append(NnpSpelling(entry, (entry,), sets=sets))
        on, off = f"{_NNP}{sep}true", f"{_NNP}{sep}false"
        # The last entry wins (#884). Every false spelling is put after a true
        # one, because alone it leaves the flag unset whether or not the rule
        # recognises it; likewise every true spelling after a false one.
        for value in _FALSE:
            last = f"{_NNP}{sep}{value}"
            spellings.append(NnpSpelling(f"{on} then {last}", (on, last), sets=False))
        for value in _TRUE:
            last = f"{_NNP}{sep}{value}"
            spellings.append(NnpSpelling(f"{off} then {last}", (off, last), sets=True))
        spellings += [
            NnpSpelling(f"{_NNP} then {off}", (_NNP, off), sets=False),
            NnpSpelling(f"{off} then {_NNP}", (off, _NNP), sets=True),
            NnpSpelling(f"{on} twice", (on, on), sets=True),
            NnpSpelling(f"{off} twice", (off, off), sets=False),
        ]
        # Another key's entry, before or after, overrides nothing.
        for other in ("seccomp:unconfined", "label:disable", "apparmor:docker-default"):
            spellings += [
                NnpSpelling(f"{on} then {other}", (on, other), sets=True),
                NnpSpelling(f"{other} then {on}", (other, on), sets=True),
                NnpSpelling(f"{off} then {other}", (off, other), sets=False),
            ]
    for key in ("NO-NEW-PRIVILEGES", "No-New-Privileges"):
        entry = f"{key}:true"
        spellings.append(
            NnpSpelling(entry, (entry,), sets=False, rule_disagrees=_REFUSED_KEY)
        )
    return spellings


# Entries next to the flag that are not it.
NEAR_MISS_NNP = (
    "no-new-privilege:true",
    "no_new_privileges:true",
    "nonewprivileges:true",
    "new-privileges:false",
    "no-new-privileges-true",
    "true",
)


def _nnp_cases() -> list[ParameterSet]:
    return [
        pytest.param(
            spelling,
            id=spelling.case,
            marks=[pytest.mark.xfail(strict=True, reason=spelling.rule_disagrees)]
            if spelling.rule_disagrees
            else [],
        )
        for spelling in _nnp_spellings()
    ]


@pytest.mark.parametrize("spelling", _nnp_cases())
def test_every_no_new_privileges_spelling_is_graded_by_what_it_sets(
    spelling: NnpSpelling,
) -> None:
    found = _check(
        _NO_NEW_PRIVILEGES, f"    security_opt: {_flow(spelling.security_opt)}"
    )
    assert (found == []) == spelling.sets


@pytest.mark.parametrize("entry", NEAR_MISS_NNP)
def test_near_miss_entries_do_not_set_no_new_privileges(entry: str) -> None:
    found = _check(_NO_NEW_PRIVILEGES, f'    security_opt: ["{entry}"]\n')
    assert len(found) == 1
