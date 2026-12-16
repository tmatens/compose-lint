"""Host bind mounts: every spelling of the paths three rules claim, from one table.

Threat-model row #3 (``docs/ASSURANCE.md``) puts "alternate-form constructs" in
scope. A host bind can be written in short or long syntax, with a source that
Docker cleans before it mounts, a mode in several token orders, and a target
Compose cleans too. Each path CL-0013 and CL-0025 claim is one row in
``BINDS``, as is each socket directory and a path for each runtime socket
CL-0001 claims, built from the rules' own tuples so that a new member is a new row; the
generators derive every spelling from a row, so a new row is covered by every
generator and a new generator covers every row (#1021).
``tests/test_CL0016_spellings.py`` is the model.

This file checks that the linter treats equivalent inputs equivalently. Whether
two spellings *are* equivalent to Docker is the premise checks' job, and a
generator is added only where the repo records that the spelling reaches the
same object:

- **Source cleaning** (trailing slash, leading and interior ``//``, ``/./``, a
  ``..`` that folds back): ``normalize_host_path`` and
  ``tests/test_CL0001.py::TestRootSpellingNormalisation``. Re-measured for
  #1021 on Docker 29.9.3 / Compose 5.7.1, from a scratch host directory:
  ``inspect`` shows the cleaned source for each.
- **A relative climb** from the compose file's directory, and
  ``${VAR:-<path>}``: the parser's bind-source resolver (ADR-023).
- **Mode reading**: the ``_cl0025_short_mode_tokens`` premise check, whose
  measured table this file's expectations are held to. ``:z``, ``:Z`` and no
  mode at all are not rows of that table; they rest on its recorded rule that
  only ``ro`` and ``rw`` are read and any other token is ignored.
  ``read_only`` as a quoted boolean: ``rules/_bool.py``.
- **Target cleaning** (trailing slash, ``//``, ``..``): ADR-024's #1208
  amendment. ``/./`` in a target is not named there; it was measured for
  #1021 on the versions above.
- **A ``~`` source**: only ``~/<dir>/``, ``~/./<dir>`` and ``~/x/../<dir>``,
  the three forms measured for #1021 on the versions above.

Two assertions are made of every spelling, against the row's canonical spelling
in the same mode:

- **Grade.** The same rule and severity, or no finding at all. The mode decides
  which rule owns a row: CL-0025 owns a root-equivalent path mounted writable,
  CL-0013 the same path mounted read-only, and neither owns a read-only mount
  of the executable, library and module trees. CL-0001 owns a control socket,
  or a directory holding one, in either mode.
- **Fingerprint.** The same SARIF fingerprint, so respelling a mount never
  re-keys an alert (ADR-024 §1). Each rule emits the source cleaned
  (``evidence_host_path``), and the target cleaned too.

Left out, with the reason:

- Long syntax with ``type:`` omitted, ``read_only: 1`` and ``:ro:z``: Compose
  refuses each, so no such file starts.
- ``${VAR}`` with no default, ``$HOME`` and ``~user``: the rules deliberately
  claim no host path for them (ADR-023).
- The ``o:`` option string on a named volume and the ``:z:x,ro`` mode: no
  demand. In the 11,111-file corpus all 41 bind-backed volumes write ``o: bind``
  and no mode has an extra colon.
- CL-0017, whose evidence is the whole entry as written: recorded on #1021. One
  of its 7 corpus findings writes a trailing slash, on the target.
- A whole-root mount: ``tests/test_CL0001.py::TestRootSpellingNormalisation``.
- ``~`` cleaning beyond the three measured forms: ``~/``, ``~/.``, ``~//<dir>``
  and a ``~`` path inside ``${VAR:-…}``. Nothing in the repo records what
  Compose does with them, and the evidence keeps such a source as written
  (``test_an_unmeasured_tilde_spelling_keeps_its_evidence_as_written``).
- A trailing slash on a source that is a file (the timezone files, the inert
  devices and the sockets): every recorded measurement used a directory.
- A Windows lint host.
"""

from __future__ import annotations

import functools
import importlib.util
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from compose_lint.engine import run_rules
from compose_lint.formatters.sarif import _partial_fingerprints
from compose_lint.models import Severity
from compose_lint.parser import loads
from compose_lint.rules._mounts import TIMEZONE_FILES
from compose_lint.rules.CL0001_docker_socket import _RUNTIME_SOCKETS, _SOCKET_DIRS
from compose_lint.rules.CL0013_sensitive_mount import (
    _EXPOSED_PATHS,
    _HOME_CREDENTIAL_DIRS,
    _HOME_ROOT,
    _INERT_DEVICES,
    _RUNTIME_DIRS,
)
from compose_lint.rules.CL0025_writable_host_root import (
    ROOT_EQUIVALENT_EXACT_PATHS,
    ROOT_EQUIVALENT_PATHS,
    WRITE_ONLY_GRANT_PATHS,
)

if TYPE_CHECKING:
    from _pytest.mark import ParameterSet

    from compose_lint.models import Finding

PREMISE_SCRIPT = (
    Path(__file__).resolve().parent.parent / "scripts" / "validate_rule_premises.py"
)

_RULES = ("CL-0001", "CL-0013", "CL-0025")

# An absolute directory for a relative source to resolve against. Any will do:
# the climb below saturates at the root whatever it is.
_BASE_DIR = Path(__file__).resolve().parent

Owner = tuple[str, Severity]
_ROOT_WRITE: Owner = ("CL-0025", Severity.CRITICAL)
_EXPOSED: Owner = ("CL-0013", Severity.HIGH)
_SOCKET: Owner = ("CL-0001", Severity.CRITICAL)

# === The table ====================================================================


@dataclass(frozen=True)
class Bind:
    # The host path in its canonical spelling: what Docker mounts.
    source: str
    # The rule and severity that own the mount in each mode. ``None`` is a
    # mount none of the rules may report.
    writable: Owner | None
    read_only: Owner | None
    # A regular file or a device node, not a directory.
    is_file: bool = False

    def owner(self, *, read_only: bool) -> Owner | None:
        return self.read_only if read_only else self.writable


# The CL-0025 members whose read-only mount is CL-0013's disclosure finding.
# Every other member is in the executable, library or module trees, which are
# world-readable by design: read-only, neither rule owns it. Written out here
# rather than computed, so that moving a member between the two sets in the
# rule has to be a decision made in this table as well.
_READ_ONLY_DISCLOSES = frozenset(
    {
        "/etc",
        "/root",
        "/boot",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/proc",
        "/var/lib",
    }
)

# A child of each exact member that holds neither container store nor a
# member of its own. An exact member's grant is what it contains, not what lies
# below it.
EXACT_MEMBER_CHILDREN: dict[str, str] = {
    "/var/lib": "/var/lib/mysql",
    "/usr": "/usr/share",
    "/usr/lib": "/usr/lib/x86_64-linux-gnu",
    "/lib": "/lib/firmware",
    "/lib64": "/lib64/security",
}

# A string-prefix sibling of every pattern: a path that begins with the
# pattern's characters and is a different directory. They keep the ``/``
# boundary in the descent match from being dropped.
PREFIX_SIBLINGS: dict[str, str] = {
    "/etc": "/etcetera",
    "/root": "/rootfs",
    "/boot": "/bootstrap",
    "/var/lib/docker": "/var/lib/docker-data",
    "/var/lib/containerd": "/var/lib/containerd-data",
    "/proc": "/process",
    "/usr/bin": "/usr/binaries",
    "/usr/sbin": "/usr/sbinaries",
    "/usr/local/bin": "/usr/local/binaries",
    "/usr/local/sbin": "/usr/local/sbinaries",
    "/bin": "/binaries",
    "/sbin": "/sbinaries",
    "/lib/modules": "/lib/modules-extra",
    "/usr/lib/modules": "/usr/lib/modules-extra",
    "/var/lib": "/var/library",
    "/usr": "/usrlocal",
    "/usr/lib": "/usr/libexec",
    "/lib": "/library",
    "/lib64": "/lib64-compat",
    "/sys": "/system",
    "/dev": "/devel",
    "/run": "/runner",
    "/var/run": "/var/runner",
    "/home": "/homestead",
}

# A host path for each control socket CL-0001 names. Its rule matches the marker
# anywhere in the path, so one path per marker stands for the rest.
SOCKET_PATHS: dict[str, str] = {
    "docker.sock": "/var/run/docker.sock",
    "containerd.sock": "/run/containerd/containerd.sock",
    "crio.sock": "/run/crio/crio.sock",
    "podman.sock": "/run/podman/podman.sock",
    "systemd/private": "/run/systemd/private",
}

# The one marker with a ``/`` in it. CL-0001 looks for it in the source as
# written, so a spelling that splits it is graded by CL-0013 instead: see
# ``test_a_respelled_systemd_socket_is_still_a_control_socket``.
_SPLIT_MARKER = "systemd/private"

_USER_HOME = f"{_HOME_ROOT}/alice"


def _read_only_owner(member: str) -> Owner | None:
    return _EXPOSED if member in _READ_ONLY_DISCLOSES else None


def _quiet(source: str, *, is_file: bool = False) -> Bind:
    return Bind(source, writable=None, read_only=None, is_file=is_file)


def _binds() -> tuple[Bind, ...]:
    rows: list[Bind] = []

    # --- CL-0001: a control socket, or a directory holding one, in any mode ---
    for directory in _SOCKET_DIRS:
        if directory != "/":
            rows.append(Bind(directory, _SOCKET, _SOCKET))
    rows.append(Bind("/var", _SOCKET, _SOCKET))
    for marker, path in SOCKET_PATHS.items():
        if marker != _SPLIT_MARKER:
            rows.append(Bind(path, _SOCKET, _SOCKET, is_file=True))

    # --- CL-0025: matched by descent, so a child path is the member's ---------
    for member in ROOT_EQUIVALENT_PATHS:
        read_only = _read_only_owner(member)
        rows.append(Bind(member, _ROOT_WRITE, read_only))
        rows.append(Bind(f"{member}/sub", _ROOT_WRITE, read_only))

    # --- CL-0025: matched exactly, so a child path is nobody's ----------------
    for member in ROOT_EQUIVALENT_EXACT_PATHS:
        rows.append(Bind(member, _ROOT_WRITE, _read_only_owner(member)))
        rows.append(_quiet(EXACT_MEMBER_CHILDREN[member]))

    # --- The timezone files: under /etc, and not root-equivalent (#509) -------
    for path in sorted(TIMEZONE_FILES):
        rows.append(Bind(path, writable=_EXPOSED, read_only=None, is_file=True))

    # --- CL-0013: exposed in either mode --------------------------------------
    for path in _EXPOSED_PATHS:
        rows.append(Bind(path, _EXPOSED, _EXPOSED))
        rows.append(Bind(f"{path}/sub", _EXPOSED, _EXPOSED))
    for device in sorted(_INERT_DEVICES):
        rows.append(_quiet(device, is_file=True))

    # --- CL-0013: below a runtime directory. The directory is CL-0001's -------
    for directory in _RUNTIME_DIRS:
        rows.append(Bind(f"{directory}/dbus", _EXPOSED, _EXPOSED))
        rows.append(Bind(f"{directory}/user/1000", _EXPOSED, _EXPOSED))

    # --- CL-0013: the home tree, by path and by ``~`` -------------------------
    rows.append(Bind(_HOME_ROOT, _EXPOSED, _EXPOSED))
    rows.append(Bind(_USER_HOME, _EXPOSED, _EXPOSED))
    rows.append(Bind("~", _EXPOSED, _EXPOSED))
    for home in (_USER_HOME, "~"):
        for name in sorted(_HOME_CREDENTIAL_DIRS):
            rows.append(Bind(f"{home}/{name}", _EXPOSED, _EXPOSED))
            rows.append(Bind(f"{home}/{name}/sub", _EXPOSED, _EXPOSED))
            # A credential directory is matched as a whole path segment.
            rows.append(_quiet(f"{home}/{name}-backup"))
    # A project directory inside a home is the application's own (ADR-023).
    rows.append(_quiet(f"{_USER_HOME}/projects/app/data"))
    rows.append(_quiet("~/data"))

    rows.extend(_quiet(sibling) for sibling in PREFIX_SIBLINGS.values())
    return tuple(rows)


BINDS: tuple[Bind, ...] = _binds()


# === Generators ===================================================================

_TARGET = "/mnt/host"

# Each target spelling Compose cleans to ``_TARGET``.
TARGET_SPELLINGS: tuple[tuple[str, str], ...] = (
    ("target with a trailing slash", "/mnt/host/"),
    ("target with a leading //", "//mnt/host"),
    ("target with an interior //", "/mnt//host"),
    ("target with /./", "/mnt/./host"),
    ("target with ..", "/mnt/x/../host"),
)

# Each short-syntax mode, and whether the mount it makes is read-only.
SHORT_MODES: dict[str | None, bool] = {
    None: False,
    "rw": False,
    "z": False,
    "Z": False,
    "ro": True,
    "ro,z": True,
    "z,ro": True,
    "rw,ro": True,
    "ro,rw": False,
    # Compose compares each token exactly, so a padded ``ro`` is no token.
    " ro": False,
}

# Each long-syntax ``read_only:`` value as written in the file, and the same.
LONG_READ_ONLY: dict[str | None, bool] = {
    None: False,
    "true": True,
    "false": False,
    '"true"': True,
    '"false"': False,
}


def _source_spellings(bind: Bind) -> list[tuple[str, str]]:
    """Each way of writing the row's source that names the same host path."""
    source = bind.source
    spellings = [("canonical source", source)]
    head, slash, tail = source.rpartition("/")

    if source.startswith("~"):
        if slash:
            # The three forms measured after ``~``, and no others.
            spellings.append(("source with a trailing slash", f"{source}/"))
            spellings.append(("source with /./", f"{head}/./{tail}"))
            spellings.append(("source with ..", f"{head}/x/../{tail}"))
        return spellings

    if not bind.is_file:
        spellings.append(("source with a trailing slash", f"{source}/"))
    spellings.append(("source with a leading //", f"/{source}"))
    if head:
        spellings.append(("source with an interior //", f"{head}//{tail}"))
    spellings.append(("source with /./", f"{head}/./{tail}"))
    spellings.append(("source with ..", f"{head}/x/../{tail}"))
    spellings.append(("relative climb to the source", "../" * 40 + source[1:]))
    spellings.append(("source as a variable default", f"${{HOST_BIND_PATH:-{source}}}"))
    return spellings


def _short(source: str, target: str, mode: str | None) -> str:
    entry = f"{source}:{target}" + (f":{mode}" if mode is not None else "")
    return f"      - {json.dumps(entry)}\n"


def _long(source: str, target: str, read_only: str | None) -> str:
    body = (
        "      - type: bind\n"
        f"        source: {json.dumps(source)}\n"
        f"        target: {json.dumps(target)}\n"
    )
    if read_only is not None:
        body += f"        read_only: {read_only}\n"
    return body


@dataclass(frozen=True)
class Spelling:
    case: str
    # The ``volumes:`` entry, as YAML.
    entry: str
    read_only: bool


def _both_syntaxes(case: str, source: str, target: str) -> list[Spelling]:
    """One source and target in short and long syntax, writable and read-only."""
    return [
        Spelling(f"{case}, short", _short(source, target, None), False),
        Spelling(f"{case}, short :ro", _short(source, target, "ro"), True),
        Spelling(f"{case}, long", _long(source, target, None), False),
        Spelling(f"{case}, long read_only", _long(source, target, "true"), True),
    ]


def _by_source(bind: Bind) -> list[Spelling]:
    return [
        spelling
        for case, written in _source_spellings(bind)
        for spelling in _both_syntaxes(case, written, _TARGET)
    ]


def _by_mode(bind: Bind) -> list[Spelling]:
    short = [
        Spelling(
            "no mode" if mode is None else f"mode {mode!r}",
            _short(bind.source, _TARGET, mode),
            read_only,
        )
        for mode, read_only in SHORT_MODES.items()
    ]
    long = [
        Spelling(
            "long, read_only absent" if value is None else f"long, read_only {value}",
            _long(bind.source, _TARGET, value),
            read_only,
        )
        for value, read_only in LONG_READ_ONLY.items()
    ]
    return short + long


def _by_target(bind: Bind) -> list[Spelling]:
    return [
        spelling
        for case, target in TARGET_SPELLINGS
        for spelling in _both_syntaxes(case, bind.source, target)
    ]


_GENERATORS = (_by_source, _by_mode, _by_target)


def _spellings(bind: Bind) -> list[Spelling]:
    seen: dict[str, Spelling] = {}
    for generate in _GENERATORS:
        for spelling in generate(bind):
            seen.setdefault(spelling.entry, spelling)
    return list(seen.values())


# === The assertions ===============================================================


@functools.cache
def _findings(entry: str) -> tuple[Finding, ...]:
    """What the three rules report for one ``volumes:`` entry.

    Through the parser and the engine rather than each rule's ``check``, so a
    case fails whichever of the three changes what a spelling means. Cached
    because the grade and the fingerprint case of a spelling read one entry,
    and every case reads its row's canonical one.
    """
    data, lines = loads(
        f"services:\n  app:\n    image: busybox:1.37\n    volumes:\n{entry}",
        base_dir=_BASE_DIR,
        use_env=False,
    )
    return tuple(f for f in run_rules(data, lines) if f.rule_id in _RULES)


def _fingerprint(finding: Finding) -> str:
    return _partial_fingerprints("compose.yml", finding)["composeLintFinding/v2"]


def _canonical(bind: Bind, *, read_only: bool) -> str:
    return _short(bind.source, _TARGET, "ro" if read_only else None)


def _grade_cases() -> list[ParameterSet]:
    return [
        pytest.param(bind, spelling, id=f"{bind.source}: {spelling.case}")
        for bind in BINDS
        for spelling in _spellings(bind)
    ]


def _fingerprint_cases() -> list[ParameterSet]:
    return [
        pytest.param(bind, spelling, id=f"{bind.source}: {spelling.case}")
        for bind in BINDS
        for spelling in _spellings(bind)
        if bind.owner(read_only=spelling.read_only) is not None
    ]


@pytest.mark.parametrize(("bind", "spelling"), _grade_cases())
def test_every_spelling_is_graded_like_its_bind(bind: Bind, spelling: Spelling) -> None:
    owner = bind.owner(read_only=spelling.read_only)
    graded = [(f.rule_id, f.severity) for f in _findings(spelling.entry)]
    assert graded == ([owner] if owner else [])


@pytest.mark.parametrize(("bind", "spelling"), _fingerprint_cases())
def test_every_spelling_keeps_its_binds_fingerprint(
    bind: Bind, spelling: Spelling
) -> None:
    (canonical,) = _findings(_canonical(bind, read_only=spelling.read_only))
    (found,) = _findings(spelling.entry)
    assert _fingerprint(found) == _fingerprint(canonical)


def test_different_binds_keep_different_fingerprints() -> None:
    """Two host paths are two alerts, even where one pattern claims both.

    Without this, evidence that named the matched pattern instead of the path
    would pass every fingerprint case above: ``/etc`` and ``/etc/sub`` would
    agree with themselves and with each other.
    """
    for read_only in (False, True):
        digests = [
            _fingerprint(finding)
            for bind in BINDS
            if bind.owner(read_only=read_only) is not None
            for finding in _findings(_canonical(bind, read_only=read_only))
        ]
        assert len(digests) > len(ROOT_EQUIVALENT_PATHS)
        assert len(set(digests)) == len(digests)


@pytest.mark.parametrize("written", ["~/", "~/.", "~//.ssh", "~/.ssh//", "~/.ssh/."])
def test_an_unmeasured_tilde_spelling_keeps_its_evidence_as_written(
    written: str,
) -> None:
    """Evidence is cleaned only as far as Compose is recorded cleaning it.

    Nothing records what Compose does with these, so the finding is identified
    by the source exactly as the file has it.
    """
    found = _findings(_short(written, _TARGET, None))
    assert [finding.evidence for finding in found] == [written]


@pytest.mark.parametrize(
    ("written", "evidence"),
    [
        ("~/./.docker/run/docker.sock", "~/.docker/run/docker.sock"),
        ("~/x/../.docker/run/docker.sock", "~/.docker/run/docker.sock"),
        ("~//.docker/run/docker.sock", "~//.docker/run/docker.sock"),
    ],
)
def test_a_socket_below_the_home_is_cleaned_like_any_other_tilde_source(
    written: str, evidence: str
) -> None:
    """Not a row: CL-0013 reports the credential directory it sits in as well."""
    found = _findings(_short(written, _TARGET, None))
    assert {(f.rule_id, f.evidence) for f in found} == {
        ("CL-0001", evidence),
        ("CL-0013", evidence),
    }


def test_the_systemd_socket_is_a_control_socket() -> None:
    (found,) = _findings(_short(SOCKET_PATHS[_SPLIT_MARKER], _TARGET, None))
    assert (found.rule_id, found.severity) == _SOCKET


@pytest.mark.xfail(
    strict=True,
    reason=(
        "CL-0001 looks for 'systemd/private' in the source as written, so a "
        "respelling that splits it is CL-0013 HIGH. Corpus demand: 0."
    ),
)
@pytest.mark.parametrize(
    "written",
    ["/run/systemd//private", "/run/systemd/./private", "/run/systemd/x/../private"],
)
def test_a_respelled_systemd_socket_is_still_a_control_socket(written: str) -> None:
    graded = [
        (f.rule_id, f.severity) for f in _findings(_short(written, _TARGET, None))
    ]
    assert graded == [_SOCKET]


# === The table against the rules and the measurements =============================


def _patterns() -> tuple[str, ...]:
    return (
        *ROOT_EQUIVALENT_PATHS,
        *ROOT_EQUIVALENT_EXACT_PATHS,
        *_EXPOSED_PATHS,
        *_RUNTIME_DIRS,
        _HOME_ROOT,
    )


def test_every_row_is_well_formed() -> None:
    sources = [bind.source for bind in BINDS]
    assert len(set(sources)) == len(sources)
    for bind in BINDS:
        assert bind.source.startswith(("/", "~")), bind
        assert not bind.source.endswith("/"), bind
        assert bind.writable is not None or bind.read_only is None, bind


def test_every_pattern_has_a_prefix_sibling() -> None:
    assert set(PREFIX_SIBLINGS) == set(_patterns())
    for pattern, sibling in PREFIX_SIBLINGS.items():
        assert sibling.startswith(pattern), sibling
        assert sibling[len(pattern)] != "/", sibling
        assert sibling not in _patterns(), sibling


def test_every_socket_marker_has_a_path() -> None:
    assert set(SOCKET_PATHS) == set(_RUNTIME_SOCKETS)
    for marker, path in SOCKET_PATHS.items():
        assert marker in path, path


def test_every_exact_member_has_a_child() -> None:
    assert set(EXACT_MEMBER_CHILDREN) == set(ROOT_EQUIVALENT_EXACT_PATHS)
    for member, child in EXACT_MEMBER_CHILDREN.items():
        assert child.startswith(member + "/"), child


def test_read_only_ownership_agrees_with_the_rule() -> None:
    """The table's read-only split is the rule's write-only-grant set, inverted."""
    members = {*ROOT_EQUIVALENT_PATHS, *ROOT_EQUIVALENT_EXACT_PATHS}
    assert members - WRITE_ONLY_GRANT_PATHS == _READ_ONLY_DISCLOSES
    assert members >= WRITE_ONLY_GRANT_PATHS


def test_the_mode_expectations_agree_with_the_measured_table() -> None:
    """Every mode here that the premise check mounts is read as it measured."""
    spec = importlib.util.spec_from_file_location(
        "validate_rule_premises", PREMISE_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    measured = dict(module._short_mode_cases())
    shared = [mode for mode in SHORT_MODES if mode in measured]
    assert len(shared) >= 7
    for mode in shared:
        assert SHORT_MODES[mode] is (measured[mode] == "REFUSED"), mode
    # What is left rests on the table's rule that an unknown token is ignored.
    assert {mode for mode in SHORT_MODES if mode not in measured} == {None, "z", "Z"}
