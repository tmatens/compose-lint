"""Decide which documents a run grades, the way Compose decides it.

``docker compose up`` picks its documents three ways, in this order of
precedence: an explicit ``-f``, a ``COMPOSE_FILE`` in the environment, and
otherwise discovery of a canonical filename plus the ``compose.override.yml``
sitting beside it. compose-lint follows the same shape under
[ADR-026](../../docs/adr/026-read-the-sibling-env-file.md) — *use files as
Docker Compose would, when run in that file's directory* — with the ambient
shell deliberately left out, because a ``COMPOSE_FILE`` exported in someone's
session and never written down is host state by any reading.

Two consequences are easy to miss and both are load-bearing.

**``COMPOSE_FILE`` suppresses the override merge.** It replaces discovery
outright, and ``compose.override.yml`` is something discovery finds, so Compose
does not load it (verified). ADR-025 shipped that merge as unconditional, which
made compose-lint report findings from a document Compose never reads, under a
warning asserting that Compose merges it automatically.

**A named file is never dropped.** ADR-026 §4: ``.env`` may *expand* what is
graded, never shrink it for a file the user named. A runtime does what it is
told; a gate must not let the artifact under inspection define its own scope,
which is ShellCheck's reason for refusing to let a checked script enable
``external-sources`` for itself. Both first-party integrations pass explicit
file lists — pre-commit appends filenames, ``action.yml`` passes
``TARGET_FILES`` — so without this rule a contributor could shrink a CI gate by
committing one file. In bare discovery there is no named file to protect and
``COMPOSE_FILE`` replaces discovery exactly as Compose does.

**``-f`` names one project, and wins.** ``-f a.yaml -f b.yaml`` is the first of
the three paths, so it is planned before either of the others is consulted
([ADR-044](../../docs/adr/044-name-a-project-with-f.md)). The list is merged in
the order given and nothing is taken out of it or added to it: a file named
twice is merged twice, because Compose merges it twice and the result differs
(measured), a ``COMPOSE_FILE`` in the sibling ``.env`` is not read for
selection, and the ``compose.override.yml`` beside the first file is not
merged. One file the run will not open stops the whole project, because every
smaller set is a project Compose never loads.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from compose_lint._env_file import (
    ENV_FILENAME,
    PIPE_REASON,
    env_read_failure,
    read_env,
)
from compose_lint._safe_read import (
    UnusablePathError,
    is_file,
    is_link_loop,
    is_symlink,
    out_of_reach,
    status,
)

if TYPE_CHECKING:
    from collections.abc import Iterable

__all__ = [
    "COMPOSE_FILE_KEYS",
    "DocumentGroup",
    "MergeReason",
    "Selection",
    "plan_documents",
]

# The names Compose discovers when nothing selects files for it.
COMPOSE_FILENAMES = [
    "compose.yml",
    "compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
]

# The overlay Compose merges automatically when it sits beside a base file.
# Measured against Compose 5.5.0: the spelling of the base does not matter.
# Any of the four base names takes whichever override exists, and when several
# do, the first in this order wins (Compose warns and names it). Pairing only
# the matching spelling missed `compose.yaml` + `docker-compose.override.yml`,
# which Compose deploys.
OVERRIDE_SEARCH = (
    "compose.override.yml",
    "compose.override.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
)

# The only keys read from a `.env` for selection. Fixed and tiny on purpose:
# the wanted-set filter (ADR-026 §5) needs to know what to keep before anything
# else about the project is known, and this is that list.
COMPOSE_FILE_KEYS = ("COMPOSE_FILE", "COMPOSE_PATH_SEPARATOR")

# Compose's default separator is the host's path separator, which would make the
# same `.env` select different documents on a Windows lint host than on the
# Linux host the stack deploys to. ADR-023 §1 already settled that question for
# path semantics -- "lexical segment math in POSIX notation on every platform" --
# and the same reasoning applies: the separator is a property of the project,
# not of the machine reading it. A Windows drive letter is not a counter-example,
# because an absolute entry is refused by `_resolve_entry` either way.
DEFAULT_PATH_SEPARATOR = ":"

# The gaps for a Compose file that is a link resolving outside the repository.
# Neither names where it resolves to: that path is the outside file, and the
# report is not the place to learn it.
_OUTSIDE_NOT_LINTED = (
    "not linted because it links to a file outside the repository (refused "
    "rather than read), so the services Compose would load from it were not "
    "graded."
)
_OUTSIDE_NOT_MERGED = (
    "not merged because it links to a file outside the repository (refused "
    "rather than read), so what Compose would merge from it was not graded."
)


class DirectoryNotSearchedError(UnusablePathError):
    """Raised when a directory could not be searched for a Compose file.

    No file was named and none could be looked for, so nothing was selected
    and there is no part of a stack that went ungraded. That is a run that
    could not start, which the CLI reports as an error, and not a coverage
    gap (ADR-036 keeps that list closed).
    """


# A `-f` file that is such a link. Compose loads every file it is given or
# refuses the project, so there is no smaller set to grade in its place.
_OUTSIDE_STOPS_PROJECT = (
    "not read because it links to a file outside the repository (refused "
    "rather than read). Compose merges every file named with -f, so the "
    "project was not linted without it."
)


class MergeReason(Enum):
    """Why a group's overlays are merged into its primary."""

    # Compose found the override beside the base file and merges it unasked.
    OVERRIDE = "override"
    # A COMPOSE_FILE list in the sibling `.env` names them.
    ENV = "env"
    # The user named them with `-f`, in this order.
    FLAG = "flag"


@dataclass(frozen=True)
class DocumentGroup:
    """One project: the file a run reports against, plus what merges into it."""

    primary: str
    overlays: tuple[str, ...] = ()
    # Why the overlays are being merged. The report has to say, and the
    # reasons are not interchangeable: a discovered override is merged
    # "because Compose merges it automatically", which is exactly the sentence
    # that was false when a COMPOSE_FILE was in play.
    reason: MergeReason = MergeReason.OVERRIDE
    # The directory whose `.env` chose these documents with `COMPOSE_FILE`,
    # when one did. Compose reads that `.env` to find the list, and what it
    # sets then wins over the `.env` beside the first file, which only fills
    # in the names it leaves unset (measured on Compose 5.8.1). The two are
    # the same directory unless the list starts in another one.
    env_dir: str | None = None

    @property
    def selected_by_env(self) -> bool:
        """Whether a ``COMPOSE_FILE`` list chose this group's documents."""
        return self.reason is MergeReason.ENV

    @property
    def paths(self) -> list[str]:
        """Every document in merge order, base first."""
        return [self.primary, *self.overlays]


@dataclass(frozen=True)
class Selection:
    """What a run will grade, and what it should say about how it decided."""

    groups: tuple[DocumentGroup, ...] = ()
    consumed: frozenset[str] = frozenset()
    notes: tuple[str, ...] = field(default=())
    # Every `.env` that will be read for this run, so the header can say so.
    # ADR-026 §5: a read that is announced is the declared input ADR-023
    # clause 2 permits; an unannounced one is the kind it forbids, and it is
    # also what makes a laptop-versus-CI difference a diff rather than a
    # mystery.
    env_files: tuple[str, ...] = ()
    # `(file, message)` for an input that was refused or unreadable, so what
    # it supplies was not graded: a `.env` that exists but could not be read,
    # or a `COMPOSE_FILE` list that was refused. These are coverage gaps, not
    # notes — the run exits 2 unless the gap is accepted — because Compose
    # still deploys what that input sets (P5: what could not be read fails
    # closed).
    gaps: tuple[tuple[str, str], ...] = ()

    def is_consumed(self, path: str) -> bool:
        """Whether ``path`` is already being graded inside another group."""
        return _key(path) in self.consumed


def _key(path: str | Path) -> str:
    """A stable identity for a path, so the same file is not graded twice.

    Lexical only: ``..`` and ``.`` segments are collapsed so ``compose.yml``
    and ``../dir1/compose.yml`` named from inside ``dir1`` are one document,
    but symlinks are not followed — ADR-023 keys everything a run does off
    the path as written, and ``resolve()`` would change that.
    """
    return os.path.normpath(Path(path).absolute())


def plan_documents(
    files: Iterable[str],
    *,
    project_files: Iterable[str] = (),
    read_env_files: bool = True,
    merge_overrides: bool = True,
) -> Selection:
    """Group ``files`` into the projects Compose would load them as.

    ``files`` empty means discovery, which is the bare ``compose-lint check``
    case. ``read_env_files=False`` is ``--no-env`` and reproduces the previous
    behaviour exactly; ``merge_overrides=False`` is ``--no-merge-overrides``.

    ``project_files`` is the ``-f`` list: one project, merged in that order.
    It is Compose's first selection path, so when it is given nothing else
    selects a document and ``merge_overrides`` has nothing to act on. The
    caller refuses ``files`` alongside it.
    """
    project = list(project_files)
    if project:
        return _plan_project(project, read_env_files=read_env_files)
    named = list(files)
    if not named:
        return _plan_discovered(
            Path(), read_env_files=read_env_files, merge_overrides=merge_overrides
        )
    return _plan_named(
        named, read_env_files=read_env_files, merge_overrides=merge_overrides
    )


def _plan_project(project: list[str], *, read_env_files: bool) -> Selection:
    """``-f``: the files as given are the project, and the first is its base.

    Nothing is deduplicated. ``-f a -f b -f a`` applies ``a`` again over ``b``
    in Compose, so the repeat is part of what was asked for.

    A file that links outside the repository is refused like any other
    (:func:`_links_outside`), and then no group is planned at all. Merging the
    rest would grade a project Compose never loads, and promoting the second
    file to base would also move the project directory, and with it the
    ``.env`` that is read and where every relative path resolves. A file that
    is missing is left for the load to report, as it is for a positional path.
    """
    first = project[0]
    directory = Path(first).parent
    gaps: list[tuple[str, str]] = []
    for path in project:
        gap = (path, _OUTSIDE_STOPS_PROJECT)
        if _links_outside(Path(path)) and gap not in gaps:
            gaps.append(gap)
    if gaps:
        return Selection(gaps=tuple(gaps))
    if any(_unexaminable(Path(path)) for path in project):
        # Left for the load to report, as a missing file is. Its `.env` and
        # its override sit behind the same directory, and a gap for each
        # would say the one thing three times.
        return Selection(
            groups=(DocumentGroup(first, tuple(project[1:]), MergeReason.FLAG),),
            consumed=frozenset(_key(path) for path in project[1:]),
        )

    notes: list[str] = []
    if read_env_files:
        parsed = read_env(directory, COMPOSE_FILE_KEYS, within=directory)
        if parsed is None:
            gaps.extend(_unreadable_env(directory))
            notes.extend(_looping_env(directory))
        elif parsed.values.get("COMPOSE_FILE"):
            # Only that the key is set. The list is not resolved, so one that
            # would have been refused cannot fail a run that never uses it.
            notes.append(
                f"{directory / ENV_FILENAME}: COMPOSE_FILE was not used to "
                "select documents, because -f names them and Compose gives -f "
                "precedence."
            )
    try:
        override = _override_beside(Path(first))
    except UnusablePathError:
        override = None  # the note below is advice; -f does not merge it
    # An override that -f names itself is merged, as one of the project's
    # files, so the note would contradict the merge warning beside it.
    named = {_key(path) for path in project}
    if override is not None and _key(override) not in named:
        notes.append(
            f"{override}: not merged, because -f names the documents and "
            "Compose merges an override only when it finds the files itself."
        )
    env_file = env_file_for(directory, read_env_files=read_env_files)
    return Selection(
        groups=(DocumentGroup(first, tuple(project[1:]), MergeReason.FLAG),),
        consumed=frozenset(_key(path) for path in project[1:]),
        notes=tuple(notes),
        env_files=(env_file,) if env_file else (),
        gaps=tuple(gaps),
    )


def _plan_discovered(
    directory: Path, *, read_env_files: bool, merge_overrides: bool
) -> Selection:
    """Discovery: no file was named, so ``COMPOSE_FILE`` may replace it wholly.

    This is the one path where honouring ``COMPOSE_FILE`` can *reduce* what is
    graded, and it is safe there precisely because nothing was named — the user
    asked "what does this project lint to", and the project's own answer is the
    file list Compose would load.
    """
    try:
        present = [name for name in COMPOSE_FILENAMES if is_file(directory / name)]
    except UnusablePathError as exc:
        # Asked before the `.env` is, so a directory that cannot be searched
        # is reported once, as that, and not as an unreadable `.env`.
        raise DirectoryNotSearchedError(directory, exc.reason) from exc
    selected, notes, gaps = _compose_file_entries(
        directory, read_env_files=read_env_files
    )
    env_file = env_file_for(directory, read_env_files=read_env_files)
    env_files = (env_file,) if env_file else ()
    if selected is not None:
        beside = _env_beside_first(selected[0], directory, read_env_files)
        return Selection(
            groups=(
                DocumentGroup(
                    selected[0],
                    tuple(selected[1:]),
                    MergeReason.ENV,
                    env_dir=str(directory),
                ),
            ),
            consumed=frozenset(_key(path) for path in selected[1:]),
            notes=tuple(notes),
            env_files=(*env_files, *beside),
            gaps=tuple(gaps),
        )
    discovered = []
    for name in present:
        candidate = directory / name
        if _links_outside(candidate):
            gaps.append((str(candidate), _OUTSIDE_NOT_LINTED))
            continue
        discovered.append(name)
    selection = _pair_with_overrides(discovered, merge_overrides, notes, gaps)
    return replace(
        selection,
        env_files=env_files if discovered else (),
        gaps=tuple(gaps),
    )


def _plan_named(
    named: list[str], *, read_env_files: bool, merge_overrides: bool
) -> Selection:
    """Explicit paths: ``COMPOSE_FILE`` may add documents, never remove one."""
    groups: list[DocumentGroup] = []
    consumed: set[str] = set()
    notes: list[str] = []
    gaps: list[tuple[str, str]] = []
    planned: set[str] = set()
    env_files: list[str] = []

    for path in named:
        if _key(path) in planned:
            continue
        if _links_outside(Path(path)):
            gap = (path, _OUTSIDE_NOT_LINTED)
            if gap not in gaps:
                gaps.append(gap)
            continue
        if _unexaminable(Path(path)):
            # Left for the load to report, as a missing file is, and without
            # a gap each for the `.env` and override behind the same failure.
            groups.append(DocumentGroup(path))
            planned.add(_key(path))
            continue
        directory = Path(path).parent
        selected, file_notes, file_gaps = _compose_file_entries(
            directory, read_env_files=read_env_files
        )
        # Two files in one directory share its `.env`; say so once.
        notes.extend(note for note in file_notes if note not in notes)
        gaps.extend(gap for gap in file_gaps if gap not in gaps)
        env_file = env_file_for(directory, read_env_files=read_env_files)
        if env_file is not None and env_file not in env_files:
            env_files.append(env_file)

        if selected is None:
            group = _with_override(path, merge_overrides, gaps)
        elif any(_key(entry) == _key(path) for entry in selected):
            # The project the .env describes contains this file, so grade the
            # project. Merge order is COMPOSE_FILE's, not the order the paths
            # happened to arrive in.
            group = DocumentGroup(
                selected[0],
                tuple(selected[1:]),
                MergeReason.ENV,
                env_dir=str(directory),
            )
            for beside in _env_beside_first(selected[0], directory, read_env_files):
                if beside not in env_files:
                    env_files.append(beside)
        else:
            # ADR-026 §4: the named file is not in the project's own list, so
            # something disagrees. Grade what was asked for, and say so rather
            # than silently dropping it.
            notes.append(
                f"{path}: COMPOSE_FILE in {ENV_FILENAME} does not include this "
                "file, so it was graded on its own. Nothing was skipped."
            )
            group = _with_override(path, merge_overrides, gaps)

        groups.append(group)
        planned.update(_key(entry) for entry in group.paths)
        consumed.update(_key(entry) for entry in group.overlays)

    return Selection(
        groups=tuple(groups),
        consumed=frozenset(consumed),
        notes=tuple(notes),
        env_files=tuple(env_files),
        gaps=tuple(gaps),
    )


def _pair_with_overrides(
    discovered: list[str],
    merge_overrides: bool,
    notes: list[str],
    gaps: list[tuple[str, str]],
) -> Selection:
    """The pre-ADR-026 behaviour: each base file plus its sibling override."""
    groups = [_with_override(path, merge_overrides, gaps) for path in discovered]
    consumed = {_key(entry) for group in groups for entry in group.overlays}
    return Selection(
        groups=tuple(groups), consumed=frozenset(consumed), notes=tuple(notes)
    )


def _links_outside(path: Path) -> bool:
    """Whether ``path`` is a link to a file outside the run's reach.

    A primary Compose file and its sibling override arrive as paths, but a path
    is not always something a person chose. Bare discovery finds the file in
    the checkout, the Action's default list and ``pattern:`` do the same, and a
    list of changed files passed to ``files:`` or by pre-commit is whatever the
    change under review committed. A ``compose.yml`` committed as a symlink to
    a file elsewhere on the machine is then content choosing what the linter
    opens, and its values reach findings.

    So the test is on the link, not on who handed the path over. A plain path
    resolves to itself and is read as given, wherever it is. A link is followed
    while its target stays inside the repository that holds it (ADR-038): a
    target there is content the change under review can already see, so
    reading it discloses nothing, and a shared file symlinked into a monorepo's
    service directories is graded as Compose deploys it. Anything else is
    refused. Symlinked directories *above* the file resolve the same on both
    sides, so a checkout under a linked home directory is unaffected.

    The same rule holds for every other file a run opens
    (:func:`~compose_lint._safe_read.out_of_reach`); here the site's own root
    is the link's directory, widened to its repository there.
    """
    # ``is_file`` follows links, so on its own it also answered "no" for a link
    # to a device, a FIFO or a directory, and for a link whose target is
    # missing. Those skipped the rule and went on to be opened. A link is asked
    # about whatever it points at; only a path that is neither a link nor a
    # regular file has nothing to ask.
    #
    # A path whose status cannot be read has nothing to ask either. The same
    # failure meets the open that follows, and the load reports it.
    try:
        if not is_symlink(path) and not is_file(path):
            return False
    except UnusablePathError:
        return False
    return out_of_reach(path, path.parent)


def _unexaminable(path: Path) -> bool:
    """Whether ``path``'s status cannot be read (not: whether it is missing)."""
    try:
        is_symlink(path)
    except UnusablePathError:
        return True
    return False


def _with_override(
    path: str, merge_overrides: bool, gaps: list[tuple[str, str]]
) -> DocumentGroup:
    """Pair ``path`` with the overlay Compose would merge into it, if any.

    The override is always found, never named, so it is contained like any
    other file the project chooses: one resolving outside the base file's
    directory is not merged, and ``gaps`` gets the reason.
    """
    if not merge_overrides:
        return DocumentGroup(path)
    # An override that cannot be looked for is not one that is absent, and
    # merging without it would grade a stack Compose may not build. The
    # error is left to end the run (`cli.main`), as an unreadable override
    # ends it at the load.
    candidate = _override_beside(Path(path))
    if candidate is None:
        pipe = _override_pipe_beside(Path(path))
        if pipe is not None:
            gap: tuple[str, str] = (
                str(pipe),
                f"not merged because {PIPE_REASON}, so what Compose "
                "merges from it was not graded.",
            )
            if gap not in gaps:
                gaps.append(gap)
        return DocumentGroup(path)
    if _links_outside(candidate):
        gap = (str(candidate), _OUTSIDE_NOT_MERGED)
        if gap not in gaps:
            gaps.append(gap)
        return DocumentGroup(path)
    return DocumentGroup(path, (str(candidate),))


def _override_beside(base: Path) -> Path | None:
    """The override Compose's own discovery would merge into ``base``, if any."""
    if base.name not in COMPOSE_FILENAMES:
        return None
    present = [
        base.parent / name for name in OVERRIDE_SEARCH if is_file(base.parent / name)
    ]
    return present[0] if present else None


def _override_pipe_beside(base: Path) -> Path | None:
    """An override beside ``base`` that is a named pipe, if there is one.

    Compose opens it and merges what it reads (measured on 5.5.0 and 5.8.1).
    It is not a regular file, so :func:`_override_beside` does not see it and
    the run graded the base alone, with nothing saying so.
    """
    if base.name not in COMPOSE_FILENAMES:
        return None
    for name in OVERRIDE_SEARCH:
        info = status(base.parent / name)
        if info is not None and stat.S_ISFIFO(info.st_mode):
            return base.parent / name
    return None


def _unreadable_env(directory: Path) -> list[tuple[str, str]]:
    """The gap for a ``.env`` in ``directory`` that exists and was not read."""
    failure = env_read_failure(directory, within=directory)
    if failure is None:
        return []
    message = (
        f"not read because {failure}, so it selected no "
        "documents and supplied no values. Compose reads it anyway, so any "
        "value it sets was not graded."
    )
    return [(str(directory / ENV_FILENAME), message)]


def _looping_env(directory: Path) -> list[str]:
    """The note for a ``.env`` in ``directory`` that is a link loop.

    A loop answers "nothing is there" to the read, so the run went on as if
    the project had no ``.env`` and said nothing. Compose does not go on: it
    refuses the project (``stat .env: too many levels of symbolic links``,
    measured on 5.5.0, for a link to itself and for a loop of two links). So
    no deployed stack is left ungraded and this is a note, not a coverage
    gap. A link whose target is missing is ignored by Compose and is read as
    absent here too, as is a looping ``.env`` beside an included file.
    """
    path = directory / ENV_FILENAME
    if not is_link_loop(path):
        return []
    return [
        f"{path} is a symbolic link that loops, so it was not read and "
        "supplied no values. Compose refuses to load a project whose "
        f"{ENV_FILENAME} loops."
    ]


def _env_beside_first(
    first: str, selecting: Path, read_env_files: bool
) -> tuple[str, ...]:
    """The ``.env`` beside a list's first file, when the list sits elsewhere.

    It is read for the names the selecting ``.env`` leaves unset, so the
    header names it too (ADR-026 section 5).
    """
    project = Path(first).parent
    if _key(str(project)) == _key(str(selecting)):
        return ()
    try:
        found = env_file_for(project, read_env_files=read_env_files)
    except UnusablePathError:
        return ()
    return (found,) if found else ()


def env_file_for(directory: Path, *, read_env_files: bool) -> str | None:
    """The ``.env`` that will be read for ``directory``, if there is one."""
    if not read_env_files:
        return None
    candidate = directory / ENV_FILENAME
    # An unusable `.env` is not one that will be read. `env_read_failure`
    # is what reports it.
    return str(candidate) if is_file(candidate, unusable=False) else None


def _compose_file_entries(
    directory: Path, *, read_env_files: bool
) -> tuple[list[str] | None, list[str], list[tuple[str, str]]]:
    """The document list ``directory``'s ``.env`` selects, and what to say.

    The third value is the coverage gaps, as ``(file, message)``: a refused
    list, or a ``.env`` that could not be read. They are not repeated in the
    notes; the caller reports them on the gap channel.

    ``None`` means no list applies — there is no ``.env``, it sets no
    ``COMPOSE_FILE``, or the one it sets was refused. A refusal falls back to
    the default behaviour rather than honouring part of the list, because a
    partially-honoured ``COMPOSE_FILE`` grades a set Compose never loads, which
    is the failure this whole mechanism exists to remove.
    """
    if not read_env_files:
        return None, [], []
    parsed = read_env(directory, COMPOSE_FILE_KEYS, within=directory)
    if parsed is None:
        return None, _looping_env(directory), _unreadable_env(directory)
    raw = parsed.values.get("COMPOSE_FILE")
    if not raw:
        return None, [], []

    separator = parsed.values.get("COMPOSE_PATH_SEPARATOR") or DEFAULT_PATH_SEPARATOR
    entries = [part for part in raw.split(separator) if part.strip()]
    resolved: list[str] = []
    for entry in entries:
        candidate = _resolve_entry(directory, entry.strip())
        if candidate is None:
            message = (
                f"COMPOSE_FILE names {entry.strip()!r}, which leaves the project "
                "directory, links outside the repository, or is missing, so the "
                "whole list was ignored and file selection fell back to the "
                "default."
            )
            return None, [], [(str(directory / ENV_FILENAME), message)]
        resolved.append(candidate)
    if not resolved:
        return None, [], []

    note = (
        f"{directory / ENV_FILENAME}: COMPOSE_FILE selects "
        f"{', '.join(Path(path).name for path in resolved)}"
    )
    if len(resolved) > 1:
        note += ", merged in that order"
    return resolved, [note + "."], []


def _resolve_entry(directory: Path, entry: str) -> str | None:
    """Resolve one ``COMPOSE_FILE`` entry, or ``None`` if it must be refused.

    Refused when the entry is absolute, when it climbs out of the project
    directory, or when no such file exists. The first two are the traversal
    guard ADR-026 §4 requires: the ``.env`` is content inside the artifact being
    linted, and a list that reaches outside the project would let it choose what
    the linter opens. The third is refused because Compose fails on it too — a
    project whose ``COMPOSE_FILE`` names a file that is not there does not start.

    The climb test is lexical and POSIX-spelled, matching ADR-023 §1: whether an
    entry escapes is a property of what it says, not of the lint host's
    filesystem, and resolving it physically would follow the lint host's
    symlinks to answer a question about the project.
    """
    if os.path.isabs(entry) or (len(entry) > 1 and entry[1] == ":"):
        return None  # absolute POSIX path, or a Windows drive-qualified one
    parts: list[str] = []
    for part in PurePosixPath(entry.replace("\\", "/")).parts:
        if part == "..":
            if not parts:
                return None  # climbs out of the project directory
            parts.pop()
        elif part not in (".", ""):
            parts.append(part)
    if not parts:
        return None
    candidate = directory.joinpath(*parts)
    if not is_file(candidate, unusable=False):
        return None
    # Second gate, on this filesystem rather than on the spelling. The climb
    # test above is deliberately lexical (ADR-023 §1), and a symlink is
    # invisible to it: a committed link named like a project-relative document
    # passes every test above while pointing anywhere on the runner. Selecting
    # one would let the artifact choose a file outside itself, which is the
    # traversal ADR-026 §4 requires this function to refuse. A link into the
    # repository stays inside the checkout and is followed (`out_of_reach`).
    if out_of_reach(candidate, directory):
        return None
    return str(candidate)
