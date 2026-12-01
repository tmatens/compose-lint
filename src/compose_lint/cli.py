"""Command-line interface for compose-lint."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, cast

from compose_lint import __version__
from compose_lint._clock import utc_today
from compose_lint._env_file import ENV_FILENAME
from compose_lint._env_quote import forget as forget_env_values
from compose_lint._output import (
    STYLE_BOLD,
    STYLE_DIM,
    STYLE_DONE,
    STYLE_WARN,
    defuse_json,
    emit,
    emit_block,
    emit_styled,
    sanitize,
)
from compose_lint._report_path import report_path
from compose_lint._safe_read import (
    UnusablePathError,
    containment_root,
    exists,
    is_file,
    out_of_reach,
    resolved,
    status,
)
from compose_lint._selection import (
    DirectoryNotSearchedError,
    DocumentGroup,
    MergeReason,
    Selection,
    plan_documents,
)
from compose_lint._service_env import (
    MACHINE_READABLE,
    describe_unread,
    resolve_env_files,
)
from compose_lint._terminal_markdown import render as render_markdown
from compose_lint._units import unit_names
from compose_lint.config import (
    CONFIG_FILENAMES,
    ConfigError,
    discover_config_path,
    load_policy,
    warn_unknown_excluded_services,
)
from compose_lint.config_emit import render_config
from compose_lint.engine import FindingLimitError, filter_findings, run_rules
from compose_lint.explain import UnknownRuleError, load_rule_doc, normalize_rule_id
from compose_lint.fix import (
    LineOutOfRangeError,
    apply_edits,
    caveat_lines,
    collect_edits,
    render_file_diff,
    reparse_or_error,
    verify_apply,
)
from compose_lint.formatters.json import build_json_log
from compose_lint.formatters.json import format_findings as format_json
from compose_lint.formatters.sarif import build_sarif_log, truncation_notice
from compose_lint.formatters.sarif import format_findings as format_sarif
from compose_lint.formatters.text import (
    color_enabled,
    format_aggregate_summary,
    format_explain_hint,
    format_header,
    format_summary,
    format_verdict,
)
from compose_lint.formatters.text import format_findings as format_text
from compose_lint.models import (
    AnnouncedGap,
    Diagnostic,
    DiagnosticKind,
    Finding,
    Severity,
)
from compose_lint.parser import (
    ComposeError,
    ComposeFileError,
    ComposeNotApplicableError,
    ComposeRefusesGap,
    load_compose_full,
    load_merged,
    merge_patched,
    unresolved_mount_sources,
)
from compose_lint.rules import get_registered_rules


def _severity_type(value: str) -> Severity:
    """Parse a severity string into a Severity enum value."""
    try:
        return Severity(value.lower())
    except ValueError:
        choices = ", ".join(s.value for s in Severity)
        raise argparse.ArgumentTypeError(
            f"invalid severity: '{value}' (choose from {choices})"
        ) from None


_FORMAT_CHOICES = ("text", "json", "sarif")


def _format_type(value: str) -> str:
    """Parse an output-format name, folding case the way ``--fail-on`` does."""
    folded = value.lower()
    if folded in _FORMAT_CHOICES:
        return folded
    choices = ", ".join(_FORMAT_CHOICES)
    raise argparse.ArgumentTypeError(
        f"invalid format: '{value}' (choose from {choices})"
    )


if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

    from _typeshed import SupportsWrite

    from compose_lint._merge import Merged
    from compose_lint.models import TextEdit


def _require_working_directory(args: argparse.Namespace) -> None:
    """Exit 2 when the working directory cannot be named.

    Every relative path a run handles is resolved from it: the identity of a
    file, the repository root, where a report is written. ``os.getcwd()``
    fails when the directory was removed under the process, and on macOS also
    when it or a parent may not be searched, which Linux allows. Asked once,
    before a file is selected, so that is one error and not a traceback from
    whichever ``Path.absolute()`` ran first.
    """
    try:
        os.getcwd()
    except OSError as exc:
        _exit_2_with_envelope(
            args,
            "the working directory could not be read "
            f"({exc.strerror or exc}), so no path can be resolved from it. "
            "Run from a directory the user compose-lint runs as may search.",
        )


def _plan(args: argparse.Namespace, files: list[str] | None = None) -> Selection:
    """Decide which documents this run grades, and say how it decided.

    Running `docker compose up` with no `-f` loads the base file *and* a sibling
    `compose.override.yml`, with no flag and no opt-in — unless a `.env` sets
    `COMPOSE_FILE`, which replaces discovery and suppresses that pairing.
    Linting the wrong set grades a document nobody deploys in either direction:
    a socket mount added by an overlay is missed entirely, and an overlay
    Compose never loads contributes findings against a stack that does not run
    it.

    The notes are stderr-only and never touch the exit code. What was read and
    what it selected is the declared input ADR-023 clause 2 requires; a run that
    silently changed its own file set would be the undeclared kind.

    ``files`` defaults to ``args.files``; ``init`` passes its single ``FILE``
    so the one document it baselines is planned exactly as ``check`` would
    plan it (ADR-011 amendment).

    ``-f`` names one project and positional paths name one project each, so
    the two together have no single reading and are refused (ADR-044).
    """
    _require_working_directory(args)
    positional = args.files if files is None else files
    project_files = args.project_files or []
    if project_files and positional:
        _exit_2_with_envelope(
            args,
            "-f/--file names the files of one project, and a FILE argument "
            "names a project of its own; pass one or the other",
        )
    try:
        selection = plan_documents(
            positional,
            project_files=project_files,
            read_env_files=not args.no_env,
            merge_overrides=not args.no_merge_overrides,
        )
    except DirectoryNotSearchedError as exc:
        _exit_2_with_envelope(
            args,
            f"{exc.path}: could not be searched for a Compose file "
            f"({exc.reason}). Check that the user compose-lint runs as may "
            "read and search it.",
        )
    for note in selection.notes:
        emit(f"note: {note}")
    if args.no_env:
        _note_env_not_read(selection)
    return selection


def _note_env_not_read(selection: Selection) -> None:
    """Say when a `.env` was there and deliberately skipped (ADR-026 §6).

    An escape hatch that silently changes what is graded is the failure the
    hatch was meant to prevent, one level up. Nothing here touches the exit
    code; the point is only that the difference is stated, so a run that
    disagrees with another machine's can be explained by reading its header
    and notes instead of guessed at.
    """
    skipped = sorted(
        {
            str(Path(group.primary).parent / ENV_FILENAME)
            for group in selection.groups
            if is_file(Path(group.primary).parent / ENV_FILENAME, unusable=False)
        }
    )
    for path in skipped:
        emit(
            f"note: {path} was not read (--no-env), so it selected no documents "
            "and supplied no values."
        )


def _why_merged(overlays: list[str], reason: MergeReason) -> str:
    """The reason a run merged ``overlays``, for the note that announces it.

    The reason is not decoration. "Compose merges it automatically" is true
    of a discovered override and false of a COMPOSE_FILE list, and stating the
    wrong one is how the pre-ADR-026 report justified reading a file Compose
    never loaded. A ``-f`` list is the third reason: nothing was found or
    selected for the user, who named every file.
    """
    if reason is MergeReason.ENV:
        return f"because COMPOSE_FILE in {ENV_FILENAME} selects them"
    if reason is MergeReason.FLAG:
        return "because -f names them as one project, in that order"
    return (
        "because Compose merges "
        + ("them" if len(overlays) > 1 else "it")
        + " automatically"
    )


def _attribute_sources(findings: list[Finding], primary: str) -> list[Finding]:
    """Tag each finding with the merged file its evidence was written in.

    Exact, not inferred: the line number a rule looked up is a
    :class:`SourcedLine` carrying its own document path, so a finding already
    knows where it came from. Only findings originating outside ``primary`` are
    tagged — the report is already headed by the primary file, and repeating it
    on every finding would be noise.
    """
    tagged: list[Finding] = []
    for finding in findings:
        source = getattr(finding.line, "source", None)
        if not _written_in(finding, primary):
            tagged.append(replace(finding, source_file=source))
        else:
            tagged.append(finding)
    return tagged


def _written_in(finding: Finding, path: str) -> bool:
    """Whether ``finding``'s evidence is written in ``path``.

    Only such a finding can be fixed by editing ``path``: its line is a line in
    that file's text. One inherited through a cross-file ``extends:`` or an
    ``include:``, or merged from an overlay, carries a line from another
    document, and an edit computed at that line against ``path`` would land on
    whatever ``path`` happens to have there. ``fix`` and SARIF's suggested
    changes both ask this one question so they cannot disagree about it.
    """
    source = getattr(finding.line, "source", None)
    return source is None or Path(source).absolute() == Path(path).absolute()


def _report_parse_error(filepath: str, exc: FileNotFoundError | ComposeError) -> str:
    """Report a ``load_compose`` parse failure to stderr and return the reason.

    Centralizes the canonical ``Error: <file>: <reason>`` line and the
    ``FileNotFoundError`` -> ``"file not found"`` wording shared by ``check``,
    ``fix`` and ``init``, so the three stay consistent. Callers keep their own
    control flow (record / flag / exit); the returned reason is for callers
    (``check``) that also collect it. Only the two true parse errors go through
    here — ``ComposeNotApplicableError`` is not an error (ADR-013) and is
    handled separately by each caller.
    """
    if isinstance(exc, ComposeFileError):
        filepath = exc.path
    reason = "file not found" if isinstance(exc, FileNotFoundError) else str(exc)
    emit(f"Error: {filepath}: {reason}")
    return reason


def _config_name(explicit: str | None, effective: Path | None) -> str | None:
    """How a suppression reason names the config the run read.

    An explicit ``--config`` keeps the user's own spelling: rendering it
    through ``Path`` turns ``other/ci.yml`` into ``other\\ci.yml`` on
    Windows. With no ``--config``, the discovered file as found — its bare
    name when it is the working directory's, ``app/.compose-lint.yml`` when
    it sits beside the compose file instead (ADR-039).
    """
    if explicit:
        return explicit
    return effective.as_posix() if effective is not None else None


def _effective_config_path(
    explicit: str | None, start: Path | None = None
) -> Path | None:
    """Return the config file path that will be used, or None if no config."""
    if explicit:
        return Path(explicit)
    return discover_config_path(start)


def _config_start(selection: Selection) -> Path:
    """The directory an implicit config is looked for in first (ADR-039).

    The first linted document's directory, as Compose takes the first ``-f``
    file's directory for the project directory. Callers have already exited
    when nothing was selected.

    ADR-039 says the first Compose file the run *lints*. A document that
    cannot be examined is not linted, and the load reports it; looking for a
    config beside it first reported a ``.compose-lint.yml`` nobody named. So
    it is the first document that can be examined, and the run directory
    when none can, as for a file with no config of its own.
    """
    for group in selection.groups:
        try:
            status(group.primary, follow=False)
        except UnusablePathError:
            continue
        return Path(group.primary).parent
    return Path(".")


# Flags handled by the top-level parser, not `check`. A flag-only invocation
# carrying one of these (e.g. `compose-lint --version`) is left untouched so the
# top-level parser sees it; any other flag-only invocation routes to `check`.
_GLOBAL_FLAGS = frozenset({"-h", "--help", "--version"})


def _subcommands() -> set[str]:
    """Return the subcommand names the argv shim should recognize.

    Bare ``compose-lint <file>`` is kept working as an implicit ``check``
    (ADR-011): when the first non-flag token is not one of these, the shim
    prepends ``check``. ``fix`` and ``init`` are recognized so
    ``compose-lint fix ...`` / ``compose-lint init ...`` route to them.
    """
    return {"check", "fix", "init"}


def _add_document_selection_flags(parser: argparse.ArgumentParser) -> None:
    """Add the flags that change *which documents* a command grades.

    One definition for ``check``, ``fix`` and ``init``, because the three must
    agree: a baseline written by ``init`` is only useful if it describes the
    document ``check`` grades, so whatever narrows one must narrow the other
    the same way and under the same name.
    """
    parser.add_argument(
        "-f",
        "--file",
        action="append",
        dest="project_files",
        metavar="FILE",
        default=None,
        help=(
            "a file of one project, as 'docker compose -f' takes it; repeat "
            "for each file, in merge order. The files are merged into the "
            "first and linted as the one configuration Compose runs. Nothing "
            "else selects a document: a COMPOSE_FILE in the sibling '.env' "
            "and the 'compose.override.yml' beside the first file are not "
            "merged. Cannot be combined with a FILE argument"
        ),
    )
    parser.add_argument(
        "--no-merge-overrides",
        action="store_true",
        default=False,
        help=(
            "lint each file on its own instead of merging the "
            "'compose.override.yml' Compose would merge beside it. The merged "
            "view is what actually runs, so this is only right when the base "
            "file is deliberately graded in isolation"
        ),
    )
    parser.add_argument(
        "--no-env",
        action="store_true",
        default=False,
        help=(
            "ignore the env files beside the Compose file: the sibling '.env' "
            "and every 'env_file:' a service names. Compose reads the '.env' "
            "to choose which documents to load (COMPOSE_FILE), so this "
            "reproduces the previous file selection exactly -- including "
            "merging an override that COMPOSE_FILE would have suppressed -- "
            "and leaves CL-0020 and CL-0021 blind to any credential an "
            "'env_file:' supplies"
        ),
    )


def _add_check_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the `check` subcommand (the default lint operation)."""
    check = subparsers.add_parser(
        "check",
        help="lint Docker Compose file(s) for security issues (default)",
        description="A security-focused linter for Docker Compose files.",
    )
    check.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help=(
            "Docker Compose file(s) to lint. If omitted, searches the "
            "current directory for compose.yml, compose.yaml, "
            "docker-compose.yml, or docker-compose.yaml."
        ),
    )
    check.add_argument(
        "--format",
        type=_format_type,
        default="text",
        dest="output_format",
        metavar="{" + ",".join(_FORMAT_CHOICES) + "}",
        help="output format (default: text)",
    )
    check.add_argument(
        "--fail-on",
        type=_severity_type,
        default=Severity.HIGH,
        metavar="{" + ",".join(s.value for s in Severity) + "}",
        help="minimum severity to trigger exit 1 (default: high)",
    )
    check.add_argument(
        "--config",
        metavar="PATH",
        help="path to .compose-lint.yml config file",
    )
    check.add_argument(
        "--strict-config",
        action="store_true",
        default=False,
        help=(
            "treat config diagnostics (unknown/typo'd rule id, unknown key, an "
            "inert reason or severity, a stale exclude_services name, both "
            "config spellings present) as errors instead of stderr warnings, "
            "so a malformed config fails loudly rather than silently disabling "
            "the wrong rule"
        ),
    )
    check.add_argument(
        "--as-of",
        metavar="DATE",
        type=_as_of_date,
        default=None,
        help=_AS_OF_HELP,
    )
    check.add_argument(
        "--skip-suppressed",
        action="store_true",
        default=False,
        help="hide suppressed findings from output",
    )
    check.add_argument(
        "--allow-partial-coverage",
        action="store_true",
        default=False,
        help=(
            "grade what could be linted even though part of the stack could "
            "not be (a coverage gap: an unresolved 'include:' or cross-file "
            "'extends:', a '.env' that could not be read, a refused "
            "COMPOSE_FILE, and the rest listed in docs/compatibility.md). "
            "Without this, a gap is an error (exit 2) so a merge gate cannot "
            "pass on a partial view; with it, the gap is reported as a warning"
        ),
    )
    _add_document_selection_flags(check)
    check.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=None,
        help=(
            "write the report to PATH instead of stdout, as one complete "
            "file ('-' is stdout, the same as leaving this out). A missing "
            "parent directory is created. Refused (exit 2): "
            "a PATH inside the repository that holds the working directory "
            "whose directory is a symbolic link leading out of it or into "
            ".git, and a PATH that is itself a symbolic link, a directory or "
            "anything else that is not a regular file"
        ),
    )
    verbosity = check.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=False,
        help=(
            "in text mode, repeat the fix block and reference URL for every "
            "finding instead of only the first occurrence per (file, rule). "
            "No effect on JSON or SARIF output."
        ),
    )
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help=(
            "in text mode, print one line per finding (no fix block, "
            "reference URL, or source excerpt). Useful for CI and repeat "
            "users. No effect on JSON or SARIF output."
        ),
    )
    check.add_argument(
        "--explain",
        metavar="CL-XXXX",
        help=(
            "print the prose documentation for a single rule and exit, "
            "through a pager on an interactive terminal. "
            "Cannot be combined with FILE arguments."
        ),
    )
    check.add_argument(
        "--no-pager",
        action="store_true",
        default=False,
        help=(
            "print --explain output directly, bypassing the pager it uses "
            "on interactive terminals. PAGER selects the pager (default: "
            "less -RFX); NO_PAGER or TERM=dumb also disables it."
        ),
    )


_AS_OF_HELP = (
    "judge each suppression's 'expires:' date as of DATE (YYYY-MM-DD) instead "
    "of today's UTC date, to reproduce a past run or to pin the day in a test"
)


def _as_of_date(value: str) -> datetime.date:
    """Parse ``--as-of`` with the same rule the config applies to ``expires:``.

    ``date.fromisoformat`` alone also takes ``20270331`` and week dates, which
    would let the flag accept a spelling the config refuses.
    """
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(
        f"expected a date written YYYY-MM-DD, not {value!r}"
    )


def _add_fix_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the `fix` subcommand (ADR-014).

    Promoted to the documented, SemVer-covered surface in 0.11.0: it carries a
    ``help=`` string so it lists in ``compose-lint --help`` like ``check``.
    """
    fix = subparsers.add_parser(
        "fix",
        help="auto-remediate auto-fixable findings (dry-run; --apply to write)",
        description=(
            "Auto-remediate auto-fixable findings. Dry-run by default: prints a "
            "unified diff and writes nothing. Pass --apply to write fixes in "
            "place. Findings with no safe automatic fix are listed with the "
            "fix to make by hand; suppressed findings are never touched."
        ),
    )
    fix.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help="Docker Compose file(s) to fix (defaults to discovery, like check)",
    )
    fix.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="write fixes in place instead of printing a dry-run diff",
    )
    _add_document_selection_flags(fix)
    fix.add_argument(
        "--only",
        action="append",
        metavar="CL-XXXX",
        dest="only",
        help="restrict fixes to the named rule(s); repeatable",
    )
    fix.add_argument(
        "--config",
        metavar="PATH",
        help="path to .compose-lint.yml config file (suppressions are honored)",
    )
    fix.add_argument(
        "--strict-config",
        action="store_true",
        default=False,
        help=(
            "treat config diagnostics (unknown/typo'd rule id, unknown key, an "
            "inert reason or severity, both config spellings present) as errors "
            "instead of stderr warnings"
        ),
    )
    fix.add_argument(
        "--as-of",
        metavar="DATE",
        type=_as_of_date,
        default=None,
        help=_AS_OF_HELP,
    )


def _add_init_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the `init` subcommand (ADR-011).

    Bootstraps a starter ``.compose-lint.yml`` from a file's findings so users
    triage suppressions deliberately instead of hand-authoring the config.
    """
    init = subparsers.add_parser(
        "init",
        help="generate a starter .compose-lint.yml from a file's findings",
        description=(
            "Generate a starter .compose-lint.yml from the findings in a single "
            "Compose file, the one in the current directory when none is "
            "named, graded the way check grades it: merged with the "
            "'compose.override.yml' beside it and with its env files read, so "
            "the suppressions it writes are the findings check will report. "
            "Every finding becomes a per-service exclude_services entry with a "
            "placeholder reason for you to triage — replace it with a real "
            "justification or delete the entry and fix the issue. Refuses to "
            "overwrite an existing config without --force."
        ),
    )
    init.add_argument(
        "file",
        nargs="?",
        default=None,
        metavar="FILE",
        help=(
            "Docker Compose file to analyze (or name a project with -f). "
            "With neither, the one Compose file in the current directory"
        ),
    )
    _add_document_selection_flags(init)
    init.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=None,
        help=(
            "where to write the config (default: .compose-lint.yml beside FILE, "
            "where check looks for it first); '-' prints it to stdout and "
            "writes no file"
        ),
    )
    init.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="overwrite an existing config file",
    )


class _Parser(argparse.ArgumentParser):
    """``argparse`` with its own output routed through the sanitizer.

    An argument the parser rejects is echoed in its error (``unrecognized
    arguments: …``), and a path from the repository reaches argv whenever a
    harness appends file names without a ``--`` first. argparse writes that
    straight to stderr, the one print site that bypassed :func:`emit`, so a
    directory named ``--##[warning]…`` issued a workflow command. Subparsers
    inherit the class, so every level is covered.

    Prefix abbreviations of long flags are off (``--app`` is not ``--apply``).
    Accepted, they would be CLI surface 1.0 freezes, and a later flag sharing
    the prefix would turn a working invocation into an "ambiguous option"
    error. They also let a path that happens to start like a flag be read as
    one, which is what the ``--`` terminator in the hook and Action guards.

    argparse's own colour is off. From Python 3.14 it styles help and usage
    with escape sequences on a terminal, and the sanitizer this class routes
    them through printed each one as a literal ``\\u001b[...m`` (#1317).
    """

    # Declared here because argparse only has the attribute from 3.14.
    color: bool

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)
        self.color = False

    def print_usage(self, file: SupportsWrite[str] | None = None) -> None:
        self._emit(self.format_usage(), file)

    def print_help(self, file: SupportsWrite[str] | None = None) -> None:
        self._emit(self.format_help(), file)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        if message:
            # The ``prog: error: ...`` line echoes the rejected argument, so
            # it is a record like any other error: `emit` indents what
            # follows a line break in it. The usage text above it is
            # compose-lint's own layout and keeps `emit_block`.
            emit(message.removesuffix("\n"))
        sys.exit(status)

    @staticmethod
    def _emit(text: str, file: SupportsWrite[str] | None) -> None:
        # argparse's own default: help and usage go to stdout unless the caller
        # (an error) asked for stderr.
        if file is sys.stderr:
            emit_block(text)
        else:
            (sys.stdout if file is None else file).write(sanitize(text))


def _build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser and its subcommands."""
    parser = _Parser(
        prog="compose-lint",
        description="A security-focused linter for Docker Compose files.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    # Typed as the base class the helpers take; the parsers it builds are
    # `_Parser`s, because a subparser inherits its parent's class.
    subparsers = cast(
        "argparse._SubParsersAction[argparse.ArgumentParser]",
        parser.add_subparsers(dest="command", metavar="COMMAND"),
    )
    _add_check_subparser(subparsers)
    _add_fix_subparser(subparsers)
    _add_init_subparser(subparsers)
    return parser


def _value_options(parser: argparse.ArgumentParser) -> frozenset[str]:
    """Option strings, across every subcommand, that consume the next token.

    Derived from the parsers rather than listed by hand, so adding a
    ``--flag VALUE`` to any subcommand cannot quietly reintroduce the
    misrouting the argv shim guards against.
    """
    options: set[str] = set()
    pending = [parser]
    while pending:
        current = pending.pop()
        for action in current._actions:  # noqa: SLF001 - argparse has no public walk
            if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
                pending.extend(action.choices.values())
            elif action.option_strings and action.nargs != 0:
                options.update(action.option_strings)
    return frozenset(options)


def _first_positional(argv: list[str], value_options: frozenset[str]) -> str | None:
    """The first token that could be a subcommand, or None if there is none.

    ``--`` ends the search: by the documented contract everything after it is
    a path. The value of an option that takes one (``--config PATH``) is
    skipped, so ``--config fix`` reads as a path for ``--config``, not as the
    ``fix`` subcommand. An option with its value attached (``--config=fix``)
    is a single dash-prefixed token and needs no skipping.
    """
    tokens = iter(argv)
    for token in tokens:
        if token == "--":
            return None
        if token in value_options:
            next(tokens, None)
            continue
        if token.startswith("-"):
            continue
        return token
    return None


def _normalize_argv(argv: list[str], value_options: frozenset[str]) -> list[str]:
    """Rewrite ``argv`` so bare invocations route to the ``check`` subcommand.

    Preserves the pre-subcommand CLI: ``compose-lint <file>``,
    ``compose-lint -q``, and ``compose-lint --explain CL-XXXX`` keep working as
    ``check``. An explicit subcommand (``check ...``) is left untouched, as is a
    flag-only invocation of a global flag (``--version``, ``--help``) so the
    top-level parser handles it. The heuristic keys off the first positional
    token, mirroring ADR-011's implementation note, and stops at ``--`` — so
    ``compose-lint -- init`` lints a file named ``init`` rather than routing to
    ``init``, and ``--config fix compose.yml`` is a ``check`` with a config
    named ``fix``. Known limit: an abbreviated long option (``--conf fix``,
    which argparse accepts) is not in ``value_options``, so only the
    spelled-out option protects its value.
    """
    if not argv:
        return ["check"]
    first_positional = _first_positional(argv, value_options)
    if first_positional in _subcommands():
        return argv
    before_end_of_options = argv[: argv.index("--")] if "--" in argv else argv
    if first_positional is None and _GLOBAL_FLAGS.intersection(before_end_of_options):
        return argv
    return ["check", *argv]


def _utf8_stdio() -> None:
    """Make stdout/stderr UTF-8 on Windows, matching every other platform.

    Windows pipes and redirected files inherit the locale code page
    (typically cp1252), which cannot encode the characters this tool
    prints — the ⚠/· verdict marks and the │/─ excerpt gutters — so any
    run with findings died with UnicodeEncodeError instead of a report.
    Interactive consoles are unaffected: modern Python drives them through
    the wide-character API and they are already UTF-8-capable, so this
    only changes what lands in pipes and files — where UTF-8 is what the
    other platforms (and PEP 686's direction) already produce.
    """
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and stream.encoding.lower() not in (
            "utf-8",
            "utf8",
        ):
            stream.reconfigure(encoding="utf-8")


def _discard_stdout() -> None:
    """Point stdout at the null device so no further write can fail.

    The interpreter flushes ``sys.stdout`` one last time after ``main``
    returns, outside any handler this module can install. If the earlier write
    failed, that flush raises again and CPython reports the unraisable error
    and exits **120** — overriding whatever code we chose. Replacing the
    underlying file descriptor is what makes the chosen exit code stick.
    """
    # `with open` rather than os.open/os.close: the /dev/null handle is closed on
    # every path, including a stream with no descriptor or a failed dup2.
    with (
        contextlib.suppress(AttributeError, OSError, ValueError),
        open(os.devnull, "wb") as null,
    ):
        os.dup2(null.fileno(), sys.stdout.fileno())


def _abort_on_write_failure(exc: OSError) -> NoReturn:
    """Report a failed stdout write as exit 2 (ADR-006).

    A run whose verdict never reached stdout did not complete, which is
    exactly what exit 2 means — "compose-lint itself couldn't run" — and is
    the reason this is not left to the shell convention of dying quietly on
    ``EPIPE``. Exit 1 is worse than either: it means "findings at or above
    the threshold", so ``compose-lint check clean.yml | head`` would report a
    clean file as a failing gate.
    """
    _discard_stdout()
    emit(f"Error: could not write output: {exc.strerror or exc}")
    sys.exit(2)


def _stdout_print(*args: object, **kwargs: Any) -> None:
    """``print`` to stdout, turning a failed write into the documented exit 2.

    Wrapping the writes themselves — rather than catching ``OSError`` around
    the whole run — is what keeps the diagnostic honest: only an error raised
    by writing the report becomes "could not write output". An ``OSError``
    from anywhere else still surfaces as itself.
    """
    try:
        print(*args, **kwargs)
    except OSError as exc:
        _abort_on_write_failure(exc)


# `less` flags mirror git's defaults: -R passes ANSI color through, -F exits
# immediately when the doc fits one screen (short docs never trap the reader
# in a pager), -X skips the alternate screen so the tail stays in scrollback.
_DEFAULT_PAGER = ("less", "-R", "-F", "-X")

# Labels for less's otherwise-bare `:` prompt. The pager's controls are pure
# convention, so the default pager names the ones a reader needs; a user's
# own PAGER keeps whatever prompt they configured. The text must avoid the
# characters less expands in prompt strings (`%`, `?`, `:`, `.`, `\`) —
# rule ids (CL-NNNN) are safe by construction.
_PAGER_HINTS = "Space next · b back · q quit"


def _pager_argv(*, tty: bool, rule_id: str) -> list[str] | None:
    """Resolve the pager command for ``--explain``, or None to print directly.

    Paging is presentation only and engages solely for a human at an
    interactive terminal, so machine consumers (pipes, redirects, CI) always
    receive the byte-identical plain dump (ADR-034). ``NO_PAGER`` (any
    non-empty value) disables it, mirroring ``NO_COLOR``'s contract for
    color; ``TERM`` unset or ``dumb`` means no terminal worth paging on;
    ``PAGER`` overrides the default command, and a blank ``PAGER`` disables
    paging outright.
    """
    if not tty:
        return None
    if os.environ.get("NO_PAGER"):
        return None
    if os.environ.get("TERM", "") in ("", "dumb"):
        return None
    pager = os.environ.get("PAGER")
    if pager is None:
        return [*_DEFAULT_PAGER, f"-Ps{rule_id} · {_PAGER_HINTS}"]
    return shlex.split(pager) or None


# Prose wider than this is hard to read however wide the terminal is.
_EXPLAIN_MAX_WIDTH = 100


def _render_for_terminal(doc: str) -> str:
    """Render a rule doc's markdown for the terminal it is about to be shown on.

    Called only when stdout is a terminal: piped output stays the raw markdown
    (ADR-034). Color follows the same rules as everywhere else, and without it
    the markup is still stripped and the text re-wrapped.
    """
    columns = shutil.get_terminal_size(fallback=(80, 24)).columns
    return render_markdown(
        doc, width=min(columns, _EXPLAIN_MAX_WIDTH), color=color_enabled()
    )


def _page_rule_doc(text: str, rule_id: str) -> bool:
    """Try to display rule prose through a pager; True when it displayed.

    A pager that cannot be spawned is a signal to fall back, not an error:
    the published image is distroless, so ``docker run -t`` yields a TTY
    with no pager binary behind it. A pager that exits nonzero is treated
    the same way — busybox's ``less`` rejects flags like ``-Ps`` with a
    usage error, which would otherwise swallow the doc on Alpine. The cost
    of that rescue is bounded: a pager that dies nonzero *after* showing
    content leads to the doc printing twice, never to it printing not at
    all. A viewer quitting before EOF (EPIPE, then ``q`` → exit 0) still
    counts as displayed.
    """
    argv = _pager_argv(tty=sys.stdout.isatty(), rule_id=rule_id)
    if argv is None:
        return False
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE)
    except OSError:
        return False
    stdin = proc.stdin
    if stdin is not None:
        with contextlib.suppress(BrokenPipeError, OSError):
            stdin.write((text + "\n").encode("utf-8"))
            stdin.close()
    return proc.wait() == 0


def _dispatch(args: argparse.Namespace) -> NoReturn:
    """Route to the subcommand handler; every branch exits."""
    if args.command == "fix":
        _run_fix(args)
    if args.command == "init":
        _run_init(args)
    _run_check(args)


def _exit_on_unusable_path(
    args: argparse.Namespace | None, exc: UnusablePathError
) -> NoReturn:
    """Report a path that could not be examined, and exit 2."""
    message = f"{exc.path}: could not be examined ({exc.reason})"
    if args is None:  # pragma: no cover - parsing touches no paths
        emit(f"Error: {message}")
        sys.exit(2)
    _exit_2_with_envelope(args, message)


def _exit_on_internal_error(
    args: argparse.Namespace | None, exc: Exception
) -> NoReturn:
    """Report an exception nothing else handled, and exit 2.

    Python's own handler exits 1, which is the code for "findings at or above
    the threshold": a crash read as a verdict, with an empty JSON or SARIF
    document on stdout. Every crash this caught was a bug with a better answer
    of its own, and each gets one where it is found; this is the backstop, so
    the next one still exits with the code that means "compose-lint could not
    run" (ADR-006) and still writes the envelope a machine consumer reads. The
    traceback is kept for the bug report, through the sanitizer like every
    other line on stderr.
    """
    emit_block("".join(traceback.format_exception(exc)))
    message = (
        f"internal error: {type(exc).__name__}: {exc}. This is a bug in "
        "compose-lint; please report it with the traceback above."
    )
    if args is None:
        emit(f"Error: {message}")
        sys.exit(2)
    _exit_2_with_envelope(args, message)


def main(argv: list[str] | None = None) -> NoReturn:
    """Main entry point for the CLI."""
    _utf8_stdio()
    # Values a previous in-process run substituted are not this run's.
    forget_env_values()
    if sys.stdout is None:
        # Started with file descriptor 1 already closed (`compose-lint … >&-`).
        # CPython leaves `sys.stdout` as None rather than a stream that fails
        # on write, so this never reaches the handlers below — it surfaces as
        # an AttributeError from whichever formatter touches stdout first.
        emit("Error: could not write output: stdout is closed")
        sys.exit(2)
    raw = sys.argv[1:] if argv is None else argv
    args: argparse.Namespace | None = None
    try:
        parser = _build_parser()
        args = parser.parse_args(_normalize_argv(raw, _value_options(parser)))
        _dispatch(args)
    except BrokenPipeError as exc:
        # Raised by a `print` when the reader closed early (`| head`).
        _abort_on_write_failure(exc)
    except UnusablePathError as exc:
        # A path whose status could not be read, at a site with no better
        # answer of its own. That is a condition of the machine, not a bug,
        # so it is reported like any other path that could not be used.
        _exit_on_unusable_path(args, exc)
    except Exception as exc:  # noqa: BLE001 - the last line of the exit contract
        _exit_on_internal_error(args, exc)
    except SystemExit:
        # Buffered stdout is not written until it is flushed, so a write
        # failure surfaces here rather than at the `print` that caused it.
        # Flush while the exit is in flight so the error can still be turned
        # into the documented code instead of escaping as an exit 120.
        try:
            sys.stdout.flush()
        except OSError as exc:
            _abort_on_write_failure(exc)
        raise


# The remedy sentence appended to every coverage gap, per command. ``check``
# can accept the gap with a flag; ``fix`` has no such flag — it never fails on
# a gap, so there is nothing to accept — and telling it to pass one sent users
# to an argument the subcommand rejects (#779). What ``fix`` needs to hear is
# that the unseen part was not fixed either.
#
# Each comes in two forms. Most gaps are a limit of compose-lint's reach, and
# Compose's merged output covers them. A `ComposeRefusesGap` is one Compose
# refuses too (an `extends:` whose base does not exist, or that loops), so
# there is no merged output to lint, and the only remedy is the reference.
@dataclass(frozen=True)
class _Remedy:
    reachable: str
    refused: str

    def for_gap(self, gap: str) -> str:
        return self.refused if isinstance(gap, ComposeRefusesGap) else self.reachable


_MERGED = "Lint the merged output (docker compose config) to cover the gap"
_FIX_REFERENCE = "Compose refuses it as well, so correct the reference"

_CHECK_GAP_REMEDY = _Remedy(
    f"{_MERGED}, or pass --allow-partial-coverage to accept it.",
    f"{_FIX_REFERENCE}, or pass --allow-partial-coverage to accept it.",
)
# Once the flag is passed the gap is accepted, and repeating the offer told
# users to do what they had just done. The merged-output route still applies:
# accepting a gap is not the same as closing it.
_CHECK_GAP_ACCEPTED_REMEDY = _Remedy(f"{_MERGED}.", f"{_FIX_REFERENCE}.")
_NOTHING_LEFT_REMEDY = _Remedy(
    "Name the file it links to, rather than the link, to lint it as given.",
    "Name the file it links to, rather than the link, to lint it as given.",
)
_FIX_GAP_REMEDY = _Remedy(
    f"What was not seen was not fixed. {_MERGED}.",
    f"What was not seen was not fixed. {_FIX_REFERENCE}.",
)
_INIT_GAP_REMEDY = _Remedy(
    "What was not seen got no suppression, and check will refuse the same gap. "
    "Lint the merged output (docker compose config) to cover it.",
    "What was not seen got no suppression, and check will refuse the same gap. "
    f"{_FIX_REFERENCE}.",
)


def _report_coverage_gaps(
    filepath: str, gaps: tuple[str, ...], *, fatal: bool, remedy: _Remedy
) -> list[Diagnostic]:
    """Report parts of ``filepath`` that were not linted; return each as a diagnostic.

    A coverage gap used to be a stderr warning, which is the one channel no
    machine consumer reads: the verdict, the exit code, JSON ``errors`` and
    SARIF ``executionSuccessful`` all still said clean while a service carrying
    ``privileged: true`` sat unparsed in an included file. For a tool whose
    shipped deployment model is a merge gate, "I could not see all of it" has
    to reach the same channels as "I found something".

    Every gap is returned, tagged ``coverage_gap``, whether or not it is
    fatal; the caller decides the channel. Fatal ones join the error channel,
    so they surface as JSON ``errors[]`` and SARIF ``toolExecutionNotifications``
    and force exit 2. With ``--allow-partial-coverage`` the gap is stated on
    stderr, the run is graded on what could be seen, and the gap still
    reaches the machine output — JSON ``warnings[]``, a ``level: warning``
    notification — because a waived gap that leaves no trace is
    indistinguishable from full coverage to anything that reads the artifact
    (ADR-015). It is also the channel the compatibility policy names for
    announcing a new gap condition one release before it is enforced.

    ``remedy`` is the caller's closing sentence, so the advice names only
    what that command can actually do; :meth:`_Remedy.for_gap` picks its form
    for each gap.

    ``gaps`` comes from the parser rather than from the document, because
    since ADR-036 the document cannot answer the question: whether an
    ``include:`` or ``extends: {file: ...}`` is a gap depends on where its path
    resolved and whether the target was readable, and only the pass that tried
    to follow it knows.
    """
    label = "Error" if fatal else "Warning"
    reported = []
    for gap in gaps:
        if isinstance(gap, AnnouncedGap):
            # In its runway release (ADR-036): a warning whatever the caller
            # asked for, tagged `unread_input` so `_file_gaps` keeps it off
            # the error channel, and with no remedy, since nothing fails.
            emit(f"Warning: {filepath}: {gap}")
            reported.append(Diagnostic(filepath, gap, DiagnosticKind.UNREAD_INPUT))
            continue
        message = f"{gap} {remedy.for_gap(gap)}"
        emit(f"{label}: {filepath}: {message}")
        reported.append(Diagnostic(filepath, message, DiagnosticKind.COVERAGE_GAP))
    return reported


def _nothing_to_lint(selection: Selection) -> str:
    """Why a run has no document to grade: none found, or all of them refused."""
    if selection.gaps:
        return "no Compose file was left to lint"
    return (
        "no Compose files found. Searched for: compose.yml, compose.yaml, "
        "docker-compose.yml, docker-compose.yaml"
    )


def _exit_2_with_envelope(
    args: argparse.Namespace,
    message: str,
    *,
    gaps: tuple[tuple[str, str], ...] = (),
) -> NoReturn:
    """Report a pre-scan failure on the machine channel too, then exit 2.

    These two branches exit before any formatter runs, so `--format json`
    produced **zero bytes** on stdout for them while every other exit-2 shape
    — a missing file, a parse error, a directory argument — produced a full
    envelope. A `jq` pipeline therefore broke or not depending on which kind
    of exit 2 it hit, and both of these are the commonest CI
    misconfigurations: the wrong working directory, and a typo'd `--config`.
    Run-level metadata a consumer can read is what the envelope exists for
    (ADR-015).
    """
    # Files the run found and refused (one resolving outside the project) are
    # the reason nothing was left to lint, so they are said first and ride the
    # envelope with the kind a consumer filters on. There is nothing to grade,
    # so `--allow-partial-coverage` has nothing to accept: this is exit 2.
    failure = [
        diagnostic
        for env_path, gap in gaps
        for diagnostic in _report_coverage_gaps(
            env_path, (gap,), fatal=True, remedy=_NOTHING_LEFT_REMEDY
        )
    ]
    emit(f"Error: {message}")
    # `fix` has no --format, so its namespace has no output_format: it reports
    # on stderr only, and its exit 2 must come from here and not from an
    # AttributeError one line later, which exited 1 with a traceback on every
    # pre-scan failure of `fix` from 0.25.0 to 0.29.0.
    output_format = getattr(args, "output_format", "text")
    # Run-level: there is no file to name, and `""` is the documented way of
    # saying so (ADR-015). SARIF omits `locations` for it rather than turning
    # the empty path into the working directory.
    failure.append(Diagnostic("", message, DiagnosticKind.RUN))
    if output_format == "json":
        _stdout_print(defuse_json(json.dumps(build_json_log([], failure), indent=2)))
    elif output_format == "sarif":
        _stdout_print(defuse_json(json.dumps(build_sarif_log([], failure), indent=2)))
    sys.exit(2)


def _refuse_output(written: str, why: str) -> NoReturn:
    """Refuse ``--output`` as a usage error, naming the path as it was typed.

    Never the resolved path: a link in the checkout puts a name the checkout
    chose into that, and this line is read by a CI log.
    """
    emit(f"Error: --output {written}: {why}; no report written")
    sys.exit(2)


def _report_target(written: str) -> Path:
    """Where ``check --output`` will write, or exit 2 when it must not.

    In CI the path is often fixed by the workflow while the checkout it lands
    in is a pull request's, so what is already at that path is not trusted:

    * A path typed inside the repository that holds the working directory
      (the working directory when there is none) must also resolve inside it,
      and outside ``.git``: the root every read of this run is held to
      (:func:`~compose_lint._safe_read.out_of_reach`). The only way it does
      not is a link in the checkout, such as a committed one, and that is
      refused rather than written through. A path typed outside that root
      (``/tmp/report.sarif``, ``../reports/r.sarif``) is the user's own
      choice, which a pull request cannot change, and is written as given.
      Whether it is typed inside is asked of the spelling alone, ``..``
      folded and no link resolved, as the root itself is found.
    * The last component is never followed. A symbolic link, a directory, a
      FIFO or a device there is refused, and so is a file with a second name.
      A report moved into a directory someone else put at the path is not at
      the path, and whatever reads the path next would read their files.

    Checked before anything is linted, so a refusal costs nothing, and again by
    :func:`_atomic_write` when the report is written.
    """
    path = Path(written)
    if path.name in ("", ".."):
        _refuse_output(written, "is not a file path")
    try:
        cwd = Path.cwd()
        typed = Path(os.path.normpath(cwd / path.parent))
        typed_inside = typed.is_relative_to(containment_root(cwd))
        parent = resolved(path.parent)
        outside = typed_inside and out_of_reach(parent, cwd)
    except (OSError, RuntimeError):  # pragma: no cover - version-dependent
        # A link loop before Python 3.13 (later versions resolve it without
        # raising, and the lstat below refuses it), or a working directory
        # that no longer exists.
        _refuse_output(written, "its directory cannot be resolved")
    if outside:
        _refuse_output(
            written,
            "resolves through a symbolic link to somewhere outside the "
            "repository, or into its .git",
        )
    target = parent / path.name
    try:
        info = target.lstat()
    except FileNotFoundError:
        return target
    except OSError as exc:
        _refuse_output(written, _write_failure(exc))
    if stat.S_ISLNK(info.st_mode):
        _refuse_output(written, "is a symbolic link, which is not written through")
    if not stat.S_ISREG(info.st_mode):
        _refuse_output(written, "exists and is not a regular file")
    if info.st_nlink > 1:
        _refuse_output(written, f"has {info.st_nlink} hard links")
    if _refuses_write(target):
        _refuse_output(written, "is not writable")
    return target


def _sources(lines: Mapping[Any, object]) -> set[str]:
    """The documents a line map records lines from: what a load merged in."""
    return {
        str(source)
        for line in lines.values()
        if (source := getattr(line, "source", None)) is not None
    }


def _write_report(written: str, target: Path, report: str) -> None:
    """Write a finished report to ``target``, or exit 2 saying it was not.

    One atomic swap, so a reader sees the previous file or the whole new one.
    A missing directory is created here, after the containment check passed
    on its resolved path, which is the path created.
    """
    existed = exists(target, unusable=True)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(target, report)
    except OSError as exc:
        # Only the condition: the exception's own text names the resolved
        # directory and a scratch file.
        _refuse_output(written, _write_failure(exc))
    if not existed:
        # A new file would keep mkstemp's 0600; a report is read by the next
        # step or tool, so it gets the mode `init` gives a new config.
        with contextlib.suppress(OSError):
            target.chmod(0o644)


def _run_check(args: argparse.Namespace) -> NoReturn:
    """Run `check`, sending the report to ``--output`` when one is given.

    The run itself is unchanged: it prints to stdout, which is pointed at a
    buffer for its duration, and exits with its verdict. What it printed is
    then written as one file. A run that printed nothing (a usage error says
    what is wrong on stderr only) writes no file, and a report that could not
    be written is exit 2 whatever the verdict was.

    The report replaces what is at the path, so `-o compose.yml` would put a
    SARIF log where the Compose file was. A path that is one of the Compose
    or config files the run read is refused, as ``init -o`` refuses it.
    """
    if args.output is None or args.output == _STDOUT:
        # `-o -` is stdout, as it is for `init`: the run prints as it does
        # with no `--output` at all, and no file is involved.
        _check(args)
    if args.explain is not None:
        emit("Error: --explain cannot be combined with --output")
        sys.exit(2)
    target = _report_target(args.output)
    buffer = io.StringIO()
    read: set[str] = set()
    code: str | int | None = 2
    with contextlib.redirect_stdout(buffer):
        try:
            _check(args, read)
        except SystemExit as stop:
            code = stop.code
        except Exception as exc:  # noqa: BLE001 - as `main` handles it
            # The envelope an internal error leaves on stdout belongs in the
            # file too: a consumer of the file is the one reading it.
            with contextlib.suppress(SystemExit):
                _exit_on_internal_error(args, exc)
    report = buffer.getvalue()
    if _is_an_input(target, read, {}):
        _refuse_output(args.output, "is one of the files this run read")
    if report:
        _write_report(args.output, target, report)
    sys.exit(code)


def _check(args: argparse.Namespace, read: set[str] | None = None) -> NoReturn:
    """Run the `check` operation: lint files and exit with the verdict code.

    ``read`` collects the Compose and config files the run opened, for the
    caller that is about to write a file and must not write over one of them.
    """
    if read is None:
        read = set()
    if args.explain is not None:
        if args.files:
            emit("Error: --explain cannot be combined with FILE arguments")
            sys.exit(2)
        # --explain emits human-readable rule prose to stdout (the requested
        # artifact of this mode). There is no JSON/SARIF form, so reject those
        # rather than silently printing markdown when one is requested.
        if args.output_format != "text":
            emit(
                "Error: --explain has no JSON or SARIF form; "
                "use the default text output"
            )
            sys.exit(2)
        try:
            canonical = normalize_rule_id(args.explain)
            doc = load_rule_doc(canonical)
        except UnknownRuleError as exc:
            if exc.kind == "malformed":
                emit(
                    f"Error: unknown rule id '{args.explain}' "
                    "(expected format: CL-XXXX)"
                )
            elif exc.kind == "retired":
                emit(f"Error: rule {exc.rule_id} was retired and is not reused")
            else:
                emit(f"Error: unknown rule id '{exc.rule_id}'")
            sys.exit(2)
        if sys.stdout.isatty():
            doc = _render_for_terminal(doc)
        if args.no_pager or not _page_rule_doc(doc, canonical):
            _stdout_print(doc)
        sys.exit(0)

    selection = _plan(args)
    if not selection.groups:
        _exit_2_with_envelope(args, _nothing_to_lint(selection), gaps=selection.gaps)

    config_start = _config_start(selection)
    try:
        policy = load_policy(args.config, strict=args.strict_config, start=config_start)
    except ConfigError as e:
        _exit_2_with_envelope(args, str(e))
    # After the load, which has already reported a config that could not be
    # looked for; asked first, that surfaced from here with no such message.
    config_path = _effective_config_path(args.config, config_start)
    disabled_rules = policy.disabled
    severity_overrides = policy.overrides
    excluded_services = policy.excluded
    as_of = args.as_of or utc_today()
    read.update(path for group in selection.groups for path in group.paths)
    if config_path is not None:
        read.add(str(config_path))

    args.files = [group.primary for group in selection.groups]
    overlay_of = {
        group.primary: list(group.overlays)
        for group in selection.groups
        if group.overlays
    }
    merge_reason = {
        group.primary: group.reason for group in selection.groups if group.overlays
    }
    env_dir_of = {group.primary: group.env_dir for group in selection.groups}

    # Print branded header in text mode before scanning begins. flush=True here
    # (and on the per-file text prints below) keeps block-buffered stdout from
    # landing after unbuffered stderr when both are captured together (2>&1).
    if args.output_format == "text":
        _stdout_print(
            format_header(
                args.files,
                # As the suppression reasons name it: the user's own spelling
                # for --config, `/` separators for a discovered file, so the
                # banner reads the same on Windows as the `files:` beside it.
                _config_name(args.config, config_path),
                args.fail_on,
                __version__,
                merged=overlay_of,
                env_files=selection.env_files,
            ),
            flush=True,
        )

    all_json: list[dict[str, object]] = []
    all_sarif: list[dict[str, object]] = []
    # Each SARIF result's finding severity, in step with all_sarif, so a
    # truncated log keeps the most severe results.
    sarif_severities: list[Severity] = []
    all_file_findings: list[tuple[list[Finding], str]] = []
    parse_errors: list[Diagnostic] = []
    coverage_errors: list[Diagnostic] = []
    # The warnings channel: accepted coverage gaps, `env_file:` targets that
    # were refused (stated on stderr as notes, and here as well so a JSON or
    # SARIF consumer is not the one reader left without a trace), and a SARIF
    # suggested change a failed fixer could not compute.
    coverage_warnings: list[Diagnostic] = []
    rule_errors: list[Diagnostic] = []
    has_errors = False
    seen_services: set[str] = set()
    gap_is_fatal = not args.allow_partial_coverage
    # A waived gap is still reported, on the non-fatal channel.
    gap_channel = coverage_errors if gap_is_fatal else coverage_warnings

    def _file_gaps(reported: list[Diagnostic]) -> None:
        """Put each reported gap on its channel; an announced one only warns."""
        for diagnostic in reported:
            if diagnostic.kind is DiagnosticKind.UNREAD_INPUT:
                coverage_warnings.append(diagnostic)
            else:
                gap_channel.append(diagnostic)

    gap_remedy = _CHECK_GAP_REMEDY if gap_is_fatal else _CHECK_GAP_ACCEPTED_REMEDY
    # A `.env` that exists but was not read, or a `COMPOSE_FILE` list that was
    # refused: Compose still deploys what either sets, so what this run did not
    # grade fails closed, the same as an `include:` it could not follow.
    for env_path, message in selection.gaps:
        _file_gaps(
            _report_coverage_gaps(
                env_path, (message,), fatal=gap_is_fatal, remedy=gap_remedy
            )
        )

    for filepath in args.files:
        overlays = overlay_of.get(filepath)
        merged: Merged | None = None
        try:
            if overlays:
                merged = load_merged(
                    [filepath, *overlays],
                    use_env=not args.no_env,
                    env_dir=env_dir_of.get(filepath),
                )
                data, lines, gaps = merged.data, merged.lines, merged.gaps
                env_values = merged.env_values
                # Not a coverage gap — coverage was achieved, not missed — so
                # this warns without touching the exit code. What it must never
                # do is stay silent: the findings below describe a document that
                # is not the file named in the report.
                why = _why_merged(overlays, merge_reason[filepath])
                emit(
                    f"warning: {filepath}: merged {', '.join(overlays)} before "
                    f"linting, {why}. Findings describe the combined "
                    "configuration."
                )
            else:
                loaded = load_compose_full(
                    filepath,
                    use_env=not args.no_env,
                    env_dir=env_dir_of.get(filepath),
                )
                data, lines, gaps = loaded.data, loaded.lines, loaded.gaps
                env_values = loaded.env_values
        except ComposeNotApplicableError as e:
            # v1 / fragment file: not malformed, just outside what we lint.
            # Per ADR-013 this is exit 0 (skipped, not a parse error). Must
            # precede the ComposeError clause below — it is a subclass.
            emit(f"{filepath}: {e}")
            continue
        except (FileNotFoundError, ComposeError) as e:
            error_path = e.path if isinstance(e, ComposeFileError) else filepath
            parse_errors.append(
                Diagnostic(
                    error_path, _report_parse_error(filepath, e), DiagnosticKind.PARSE
                )
            )
            continue

        read.update(_sources(lines))
        _file_gaps(
            _report_coverage_gaps(filepath, gaps, fatal=gap_is_fatal, remedy=gap_remedy)
        )
        for note in unresolved_mount_sources(data):
            emit(f"note: {filepath}: {note}")
        # `--no-env` covers both env files beside the document, per ADR-027 §8:
        # the flag's promise is that it reproduces the previous release, and
        # after this change that release read `env_file:` targets too.
        service_env_files = (
            {}
            if args.no_env
            else resolve_env_files(data, Path(filepath).absolute().parent)
        )
        for note in describe_unread(service_env_files):
            emit(f"note: {filepath}: {note}")
        coverage_warnings.extend(
            Diagnostic(filepath, note, DiagnosticKind.UNREAD_INPUT)
            for note in describe_unread(service_env_files, only=MACHINE_READABLE)
        )
        seen_services.update(data.get("services", {}).keys())
        # Hook and job units, and hook kind names (ADR-040 §9), so excluding
        # `app.pre_start` is not reported as an unknown service.
        seen_services.update(unit_names(data))

        def _record_rule_error(
            rule_id: str,
            service_name: str,
            exc: Exception,
            _filepath: str = filepath,
        ) -> None:
            msg = (
                f"rule {rule_id} failed on service '{service_name}': "
                f"{type(exc).__name__}: {exc}"
            )
            rule_errors.append(Diagnostic(_filepath, msg, DiagnosticKind.RULE_CRASH))
            emit(f"Error: {_filepath}: {msg}")

        try:
            findings = run_rules(
                data,
                lines,
                disabled_rules=disabled_rules,
                severity_overrides=severity_overrides,
                excluded_services=excluded_services,
                expiries=policy.expiries,
                as_of=as_of,
                on_error=_record_rule_error,
                env_values=env_values,
                env_files=service_env_files,
                config_path=_config_name(args.config, config_path),
            )
        except FindingLimitError as limit:
            # Part of the document was never graded, which is what a coverage
            # gap means; the findings graded before the stop are still reported.
            findings = limit.findings
            _file_gaps(
                _report_coverage_gaps(
                    filepath, (str(limit),), fatal=gap_is_fatal, remedy=gap_remedy
                )
            )
        # Also on the single-file path: a resolved cross-file `extends:` puts
        # lines from another document into this one's map, so a finding can be
        # written in a file the report is not headed by even with no overlay.
        findings = _attribute_sources(findings, filepath)

        if args.skip_suppressed:
            findings = [f for f in findings if not f.suppressed]

        if args.output_format == "text":
            output = format_text(
                findings,
                filepath,
                verbose=args.verbose,
                quiet=args.quiet,
                as_of=as_of,
            )
            if output:
                _stdout_print(output, flush=True)
            _stdout_print(format_summary(findings, filepath), flush=True)
            all_file_findings.append((findings, filepath))
        elif args.output_format == "sarif":
            # Structured SARIF fixes (ADR-014, promoted in 0.11.0): every
            # auto-fixable finding carries its machine-applicable edit so GitHub
            # Code Scanning can render a suggested change. Findings with no safe
            # fixer keep the prose `properties.fix` only.
            try:
                text = Path(filepath).read_text(encoding="utf-8")
            except OSError as e:
                # Parsed above, but unreadable before this second read (deleted,
                # unmounted, permission change). Record it and move on so one bad
                # file can't abort the rest of the batch.
                parse_errors.append(Diagnostic(filepath, str(e), DiagnosticKind.PARSE))
                emit(f"Error: {filepath}: {e}")
                continue
            fixes: list[tuple[Finding, list[TextEdit]]] = []
            fix_crashes: list[str] = []
            # Suggested changes are computed against one file's text using the
            # merged line map, so on a merged run they would splice at a line
            # belonging to the other document. `fix` refuses the same case;
            # SARIF must not offer through a different door what the fixer
            # declines to do. For the same reason a finding inherited from
            # another document gets no suggested change here, just as `fix`
            # defers it to manual review.
            if merged is None:
                try:
                    collected = collect_edits(
                        [f for f in findings if _written_in(f, filepath)],
                        data,
                        lines,
                        text,
                    )
                    fixes, fix_crashes = collected.fixed_edits, collected.crashes
                except Exception as e:
                    # `collect_edits` isolates each fixer, so this is a bug in
                    # the collector itself; it still costs only suggested
                    # changes. SARIF is serialized once for the whole batch, so
                    # letting it escape would destroy every *other* file's
                    # findings too (VULN-017 consequence c).
                    fix_crashes = [f"could not compute fixes: {type(e).__name__}: {e}"]
            # A fixer is part of its rule, so a failed one is a rule crash. The
            # finding was graded and still ships, only without a suggested
            # change, so the verdict is the one text and JSON give for the same
            # file: reported on the warnings channel, not as a run error.
            for crash in fix_crashes:
                emit(f"Warning: {filepath}: {crash}; no suggested change offered")
                coverage_warnings.append(
                    Diagnostic(filepath, crash, DiagnosticKind.RULE_CRASH)
                )
            all_sarif.extend(format_sarif(findings, filepath, fixes=fixes, text=text))
            sarif_severities.extend(finding.severity for finding in findings)
        else:
            all_json.extend(format_json(findings, filepath))

        failing = filter_findings(findings, args.fail_on)
        if failing:
            has_errors = True

    config_errors: list[Diagnostic] = []
    try:
        warn_unknown_excluded_services(
            excluded_services, seen_services, strict=args.strict_config
        )
    except ConfigError as e:
        # Raised after the scan, so `_exit_2_with_envelope` is the wrong
        # shape: the findings are already collected, and a JSON or SARIF
        # consumer should get them beside the error rather than an envelope
        # with nothing else in it. It rides the run-error channel instead
        # (ADR-015), which is also what makes the exit 2 below.
        emit(f"Error: {e}")
        config_errors.append(Diagnostic("", str(e), DiagnosticKind.RUN))

    # Coverage gaps ride the same structured channel as parse errors — JSON
    # `errors[]`, SARIF `toolExecutionNotifications`, exit 2 — but are counted
    # separately in the text verdict, because "could not be parsed" is not what
    # happened and the tool must not report a state that is not true.
    #
    # A crashed rule rides it too. It already sets exit 2 (below) and prints to
    # stderr, but it was absent from both machine channels: JSON reported
    # `errors: []` and SARIF reported `executionSuccessful: true` while that
    # rule's findings were silently missing from a document a gate uploads.
    # For Code Scanning that is worse than an omission — a declared rule with
    # zero results reads as "every alert for this rule is fixed", so a crash
    # closed the alerts instead of reporting itself. ADR-015 exists so a run
    # that could not complete says so in the machine output, not only on a
    # channel a gate does not read.
    run_errors = parse_errors + coverage_errors + rule_errors + config_errors

    if args.output_format == "text":
        if len(args.files) > 1:
            _stdout_print()
            _stdout_print(
                format_aggregate_summary(
                    all_file_findings,
                    len(parse_errors),
                    len(coverage_errors),
                    len(rule_errors),
                    len(config_errors),
                )
            )
        explain_hint = None if args.quiet else format_explain_hint(all_file_findings)
        if explain_hint is not None:
            _stdout_print(explain_hint)
        _stdout_print(
            format_verdict(
                all_file_findings,
                args.fail_on,
                len(parse_errors),
                len(coverage_errors),
                len(rule_errors),
                len(config_errors),
            )
        )
    elif args.output_format == "json":
        # allow_nan=False makes a stray float NaN/Infinity raise rather than emit
        # bare `NaN`/`Infinity` tokens, which RFC 8259 forbids and strict parsers
        # reject. The formatter already coerces `service` to str, so this guards
        # any future numeric field; the same applies to the SARIF dump below.
        json_log = build_json_log(all_json, run_errors, coverage_warnings)
        _stdout_print(defuse_json(json.dumps(json_log, indent=2, allow_nan=False)))
    elif args.output_format == "sarif":
        # The document reports its own truncation (one notification, owned by
        # the formatter that truncates); this side only says so on stderr. It
        # does not change the exit code (#888): every finding was graded
        # against --fail-on before any was dropped, and exiting 2 made the same
        # file pass as JSON and fail as SARIF under the same threshold.
        truncation = truncation_notice(len(all_sarif))
        if truncation is not None:
            emit(f"Warning: {truncation.message}")
        sarif_log = build_sarif_log(
            all_sarif,
            run_errors,
            severity_overrides=severity_overrides,
            warnings=coverage_warnings,
            severities=sarif_severities,
        )
        _stdout_print(defuse_json(json.dumps(sarif_log, indent=2, allow_nan=False)))

    # Parse errors, coverage gaps, crashed rules, or a strict config error.
    if run_errors:
        sys.exit(2)
    sys.exit(1 if has_errors else 0)


def _refuses_write(path: Path) -> bool:
    """Whether ``path`` exists and is marked read-only.

    A 0444 file is an explicit "do not modify" signal, and `os.replace` would
    still swap it out through the writable parent directory — so the mode has
    to be checked, not relied on. `fix --apply` did; `init --force` did not,
    and the file it overwrites is the policy governing which security rules are
    suppressed.
    """
    # Unusable counts as there: the write would fail, and saying so before
    # it is tried is the point of this check.
    return exists(path, unusable=True) and not os.access(path, os.W_OK)


class UnwritableTargetError(OSError):
    """Raised when a write target exists but is not a regular file."""


class LinkedPathError(OSError):
    """Raised when a fix target is a symlink or a multiply-linked file."""


def _write_failure(exc: OSError) -> str:
    """Describe a write failure without echoing the internal temp path.

    An unhandled ``OSError`` renders as ``[Errno 13] Permission denied:
    '/abs/path/.compose.yml.k6ydh20a.tmp'`` — an errno decoration and a scratch
    filename the caller never chose. The caller already names the file it was
    asked to write, so only the condition belongs here.
    """
    return exc.strerror or str(exc)


def _atomic_write(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` atomically, preserving its mode.

    A fix must never leave a half-written Compose file: an interrupted in-place
    write (crash, full disk) would corrupt a file ``docker compose`` then
    refuses to start. Write to a temp file in the same directory, flush it to
    disk, and ``os.replace`` it into place — a reader sees either the old file or
    the complete new one, never a truncated mix. The original file's permission
    bits carry over so the fix neither relaxes nor tightens them. ``newline=""``
    writes the computed text verbatim, with no newline translation.

    Raises :class:`LinkedPathError` when the target is a symlink or has more
    than one name. ``os.replace`` swaps the *entry*, not the inode behind it, so
    on a symlink it drops a regular file over the link and leaves the file the
    stack actually deploys untouched — while the run reports the fix applied.
    On a hard link it breaks the link, so the two names silently diverge. In
    both cases the honest answer is that this write cannot do what the caller
    asked, which is a refusal, not a success (ADR-014: refuse, never guess).
    """
    # None for a new file (`init`): nothing to link past or preserve.
    info = status(path, follow=False)
    if info is not None and stat.S_ISLNK(info.st_mode):
        raise LinkedPathError(
            "is a symbolic link; writing here would replace the link and leave "
            "its target — the file that is actually deployed — unchanged; "
            "point the fix at the target instead"
        )
    if info is not None and not stat.S_ISREG(info.st_mode):
        # A directory has st_nlink >= 2, so without this it would be reported
        # as a hard link, which is not what is wrong with it.
        raise UnwritableTargetError("not a regular file; refusing to write over it")
    if info is not None and info.st_nlink > 1:
        raise LinkedPathError(
            f"has {info.st_nlink} hard links; replacing it would break the link "
            "and leave the other names on the old content"
        )

    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as tmp:
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        # Best-effort mode carry-over; the swap below still lands the content.
        # setuid/setgid/sticky are deliberately dropped: a Compose file has no
        # business carrying them, and re-applying them to a file this process
        # just created would hand those bits to a new inode.
        if info is not None:
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, stat.S_IMODE(info.st_mode) & 0o777)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _merged_reparser(
    filepath: str, overlays: list[str] | None, *, use_env: bool = True
) -> Callable[[str], tuple[dict[str, Any], dict[str, int]]] | None:
    """Re-parse hook that merges a candidate patch with its overlay.

    ``verify_apply`` checks properties of the document Compose runs. On a merged
    run that is the patched base *plus* the overlay, so the candidate has to be
    re-merged before the engine sees it. Returns None when nothing is merged,
    which leaves the default single-file re-parse in place.
    """
    if not overlays:
        return None

    def reparse(candidate: str) -> tuple[dict[str, Any], dict[str, int]]:
        return merge_patched(candidate, filepath, overlays, use_env=use_env)

    return reparse


def _validated_only(raw: list[str] | None, *, strict: bool) -> set[str] | None:
    """Normalize ``--only`` ids and say so when one names no rule.

    ``--only`` took any string. ``--only cl-0014`` — the right id, lower-cased
    — matched nothing, printed "nothing to fix" and exited 0, which is
    indistinguishable from a clean repo; so did ``CL-9999`` and ``banana``. A
    CI remediation step pinned to a typo therefore goes green forever, which
    is the failure a gate must not have.

    Case is normalized because ``--explain`` already does it, and answering
    the same input two different ways on one CLI is the inconsistency that
    gets frozen at 1.0. An id that matches no rule is a diagnostic rather
    than a hard error, matching how an unknown rule id in the config file is
    treated — and ``--strict-config`` promotes it the same way.
    """
    if not raw:
        return None
    known = {cls().metadata.id for cls in get_registered_rules()}
    resolved: set[str] = set()
    for value in raw:
        candidate = value.strip().upper()
        if candidate in known:
            resolved.add(candidate)
            continue
        message = (
            f"--only {value!r} names no rule, so it selects nothing "
            "(check for a typo or a retired rule)"
        )
        if strict:
            emit(f"Error: {message}")
            sys.exit(2)
        emit(f"Warning: {message}")
    return resolved


def _line_after_edits(line: int, edits: list[TextEdit]) -> int:
    """Where ``line`` lands once ``edits`` are written.

    An edit shifts a later line by the newlines it adds less the ones it
    removes. Edits that end on ``line`` itself only move it when they end at
    its first column — an insertion of whole lines above it.
    """
    shift = 0
    for edit in edits:
        if edit.end_line < line or (edit.end_line == line and edit.end_col == 1):
            shift += edit.replacement.count("\n") - (edit.end_line - edit.start_line)
    return line + shift


def _origin(finding: Finding) -> str:
    """The document ``finding`` is written in, as a report names it."""
    source = getattr(finding.line, "source", None)
    return report_path(str(source)) if source else ""


def _by_hand_entries(
    findings: list[Finding],
    edits: list[TextEdit] | None = None,
    *,
    with_source: bool = False,
) -> list[tuple[str, str | None]]:
    """One line per finding ``fix`` left for the user: where, which rule, what to do.

    The first line of the rule's own ``fix:`` guidance, the text ``check``
    prints, so the user is told the fix and not just that one exists. Line
    numbers are the written file's when ``edits`` were applied, so they match
    the ``check`` that follows. ``with_source`` prefixes the document a
    finding is written in, for findings from more than one other file.

    Returned as styled parts for :func:`emit_styled`, each entry on its own
    line: the rule id is dim, as in ``check``'s rule column.
    """

    def entry(f: Finding) -> tuple[int, str, str, str]:
        line = f.line if isinstance(f.line, int) else None
        if line is not None and edits:
            line = _line_after_edits(line, edits)
        where = f"line {line}" if line is not None else "line ?"
        if with_source:
            where = f"{_origin(f)} {where}"
        return (line or 0, f.rule_id, where, _fix_summary(f))

    parts: list[tuple[str, str | None]] = []
    for _, rule_id, where, action in sorted(map(entry, findings)):
        parts += [(f"\n{where}  ", None), (rule_id, STYLE_DIM), (f"  {action}", None)]
    return parts


def _first_sentence(text: str) -> str:
    """The first line of ``text``, cut at the end of its first sentence."""
    line = text.strip().split("\n", 1)[0].strip()
    for match in re.finditer(r"(?<=[.!?])\s", line):
        if not line[: match.start()].endswith(_ABBREVIATIONS):
            return line[: match.start()]
    return line


# A full stop that ends one of these does not end the sentence.
_ABBREVIATIONS = ("e.g.", "i.e.", "etc.", "vs.", "cf.")


def _fix_summary(finding: Finding) -> str:
    """One line saying what to do about ``finding``.

    The opening sentence of the rule's ``fix:`` guidance — the text ``check``
    prints in full. Guidance that opens with a lead-in to a YAML example
    ("Drop all capabilities and add back only what is needed:") keeps the
    lead-in as the instruction; the example itself is left to ``check``.
    """
    if not finding.fix:
        return _first_sentence(finding.message).rstrip(".")
    return _first_sentence(finding.fix).rstrip(":.")


def _emit_by_hand(
    filepath: str, manual: list[Finding], edits: list[TextEdit] | None = None
) -> None:
    """Name the findings left to fix by hand, if any, beneath a summary line."""
    if manual:
        emit_styled(
            [
                (f"{filepath}: ", None),
                (f"{len(manual)} to fix by hand:", STYLE_BOLD),
                *_by_hand_entries(manual, edits),
            ],
            color=_stderr_color(),
        )


def _stderr_color() -> bool:
    """Whether a status line on stderr may be colored (see ``color_enabled``)."""
    return color_enabled(sys.stderr)


def _run_fix(args: argparse.Namespace) -> NoReturn:
    """Run the `fix` operation (ADR-014).

    Dry-run by default: a unified diff of proposed edits goes to stdout and
    status goes to stderr; nothing is written. ``--apply`` writes edits in
    place. Suppressed/excluded findings (``.compose-lint.yml``) are never fixed.
    Exit 0 on success, 2 on usage/parse error — findings are the input, not the
    failure signal, so residual manual-only findings do not change the code.
    """
    selection = _plan(args)
    if not selection.groups:
        _exit_2_with_envelope(args, _nothing_to_lint(selection), gaps=selection.gaps)

    config_start = _config_start(selection)
    try:
        policy = load_policy(args.config, strict=args.strict_config, start=config_start)
    except ConfigError as e:
        _exit_2_with_envelope(args, str(e))
    disabled_rules = policy.disabled
    severity_overrides = policy.overrides
    excluded_services = policy.excluded
    as_of = args.as_of or utc_today()

    for env_path, message in selection.gaps:
        _report_coverage_gaps(env_path, (message,), fatal=False, remedy=_FIX_GAP_REMEDY)
    args.files = [group.primary for group in selection.groups]
    fix_overlay_of = {
        group.primary: list(group.overlays)
        for group in selection.groups
        if group.overlays
    }
    fix_env_dir_of = {group.primary: group.env_dir for group in selection.groups}

    only = _validated_only(args.only, strict=args.strict_config)
    # The suppression reason names the file actually read, which with no
    # --config may be a discovered .compose-lint.yaml rather than the .yml
    # the engine defaults to.
    fix_config_name = _config_name(
        args.config, _effective_config_path(args.config, config_start)
    )
    had_error = False

    for filepath in args.files:
        overlays = fix_overlay_of.get(filepath)
        try:
            if overlays:
                merged = load_merged(
                    [filepath, *overlays],
                    use_env=not args.no_env,
                    env_dir=fix_env_dir_of.get(filepath),
                )
                data, lines, gaps = merged.data, merged.lines, merged.gaps
                env_values = merged.env_values
                resets = merged.resets
                emit(
                    f"note: {filepath}: merged {', '.join(overlays)} before "
                    "linting. Only findings written in this file can be fixed here."
                )
            else:
                loaded = load_compose_full(
                    filepath,
                    use_env=not args.no_env,
                    env_dir=fix_env_dir_of.get(filepath),
                )
                data, lines, gaps = loaded.data, loaded.lines, loaded.gaps
                env_values = loaded.env_values
                # A `!reset` needs no second document to matter: it deletes the
                # key from this file's own parsed data, and the key is still
                # written here for a fixer's insertion to collide with.
                resets = loaded.resets
        except ComposeNotApplicableError as e:
            # v1 / fragment file: skipped, not an error (ADR-013). Must precede
            # the ComposeError clause below — it is a subclass.
            emit(f"{filepath}: {e}")
            continue
        except (FileNotFoundError, ComposeError) as e:
            _report_parse_error(filepath, e)
            had_error = True
            continue

        _report_coverage_gaps(filepath, gaps, fatal=False, remedy=_FIX_GAP_REMEDY)

        try:
            # newline="" preserves the file's original line endings: read_text's
            # universal-newline translation would turn a CRLF file into LF and
            # _atomic_write would then persist the LF verbatim, so `fix --apply`
            # would rewrite every line's ending though the diff showed only one.
            with Path(filepath).open(encoding="utf-8", newline="") as fh:
                text = fh.read()
        except OSError as e:
            # Parsed above, but unreadable now (deleted, unmounted, permission
            # change) — record and continue so the rest of the batch still runs.
            emit(f"Error: {filepath}: {e}")
            had_error = True
            continue
        crashed = _CrashRecorder(filepath)
        try:
            findings = run_rules(
                data,
                lines,
                disabled_rules=disabled_rules,
                severity_overrides=severity_overrides,
                excluded_services=excluded_services,
                expiries=policy.expiries,
                as_of=as_of,
                config_path=fix_config_name,
                on_error=crashed,
                env_values=env_values,
            )
        except FindingLimitError as limit:
            # A partial set cannot be fixed safely: verify-apply compares the
            # findings before and after, and half of them were never computed.
            emit(f"Error: {filepath}: {limit} No fixes computed or written.")
            had_error = True
            continue
        if crashed:
            # The same treatment as a parse error: exit 2, nothing written, the
            # rest of the batch still runs. A crashed rule is a sweep that did
            # not finish (ADR-006), and `check` already holds on it; writing
            # the fixes the other rules found, and exiting 0, told a gate the
            # file was handled when part of it was never graded.
            emit(f"Error: {filepath}: a rule failed; no fixes computed or written")
            had_error = True
            continue

        # A finding's line knows which document it came from. Only the ones
        # written in *this* file can be edited here: its line is a line in this
        # text, and its fix lands where the user would put it by hand. A finding
        # from the overlay is left to manual review — writing it into the base
        # would put the key in a file the overlay overrides anyway.
        def _is_local(f: Finding, _path: str = filepath) -> bool:
            return _written_in(f, _path)

        fixable_findings = [f for f in findings if _is_local(f)]
        deferred = [f for f in findings if not _is_local(f)]
        if deferred:
            # Named from the findings themselves, not from `overlays`: since
            # ADR-036 a finding can come from a document this file `extends:`
            # rather than from an overlay merged beside it, and the overlay
            # list is empty in that case — which printed the sentence with a
            # blank where the file should be.
            # Spelled as `check` spells the same file (#887): an `extends:`
            # or `include:` document is held by its absolute path, and printing
            # that put the lint host's directory in the message.
            origins = sorted({_origin(f) for f in deferred})
            emit_styled(
                [
                    (f"{filepath}: {len(deferred)} finding(s) come from ", None),
                    (f"{', '.join(origins)}; fix by hand there:", STYLE_BOLD),
                    *_by_hand_entries(deferred, with_source=len(origins) > 1),
                ],
                color=_stderr_color(),
            )
        result = collect_edits(
            fixable_findings, data, lines, text, only=only, resets=resets
        )
        if result.crashes:
            # A fixer failed: a bug in compose-lint, so the same fail-closed
            # treatment as a crashed rule. Refuse this file, write nothing, let
            # the rest of the batch run (VULN-017).
            for crash in result.crashes:
                emit(f"Error: {filepath}: {crash}; no fixes written")
            had_error = True
            continue

        # Emitted before the edits are weighed so the reason survives every
        # path below: a refusal a count cannot explain is the one the user has
        # to be told about, whether or not anything else in the file was fixed.
        for note in result.notes:
            emit(f"{filepath}: {note}")

        if not result.edits:
            if result.manual:
                emit_styled(
                    [
                        (f"{filepath}: nothing fix can apply automatically; ", None),
                        (f"{len(result.manual)} to fix by hand:", STYLE_BOLD),
                        *_by_hand_entries(result.manual),
                    ],
                    color=_stderr_color(),
                )
            else:
                emit(f"{filepath}: nothing to fix")
            continue

        try:
            patched = apply_edits(text, result.edits)
        except LineOutOfRangeError as e:
            emit(f"Error: {filepath}: could not apply fixes: {e}")
            had_error = True
            continue

        # Safety net (ADR-014): re-parse the candidate before persisting it. If
        # the combined edits do not produce valid Compose, that is a fixer bug,
        # not user error — refuse the whole apply, write nothing, and surface the
        # diff plus the parse error so it is diagnosable (issue #261).
        guard_error = reparse_or_error(patched, Path(filepath).absolute().parent)
        if guard_error is not None:
            emit_block(render_file_diff(filepath, text, patched, result.caveats))
            emit(
                f"Error: {filepath}: computed fix does not parse as Compose "
                f"({guard_error}); no changes written"
            )
            had_error = True
            continue

        # Layer above the parse net (ADR-014): valid Compose is not enough — the
        # patch must also leave untouched config intact, converge on a second
        # pass, and raise no new finding. A failure here is a fixer bug too:
        # refuse, write nothing, and surface the diff for diagnosis.
        verify_error = verify_apply(
            data,
            findings,
            result,
            patched,
            base_dir=Path(filepath).absolute().parent,
            only=only,
            env_values=env_values,
            disabled_rules=disabled_rules,
            severity_overrides=severity_overrides,
            excluded_services=excluded_services,
            expiries=policy.expiries,
            as_of=as_of,
            # The properties being verified — structure preserved, converges,
            # no new finding — are properties of the document Compose runs, so
            # the candidate is re-merged with the overlay before they are
            # checked. Verifying the patched base alone would compare a
            # single-file result against a merged one.
            reparse=_merged_reparser(filepath, overlays, use_env=not args.no_env),
            # Unconditional, like the edit pass above: since ADR-036 a document
            # merges others through `include:` and cross-file `extends:` with no
            # overlay at all, and `_is_local` answers from the finding's own
            # source file rather than from how the document was assembled.
            fixable=_is_local,
            resets=resets,
        )
        if verify_error is not None:
            emit_block(render_file_diff(filepath, text, patched, result.caveats))
            emit(f"Error: {filepath}: {verify_error}; no changes written")
            had_error = True
            continue

        if args.apply:
            if _refuses_write(Path(filepath)):
                # Exit 2, matching the three sibling write refusals — a symlink
                # target, a hard link, and an unwritable directory all report
                # the same way, and `init --force` on this same predicate does
                # too. Reporting exit 0 here meant the documented Docker recipe
                # (`docker run -v "$(pwd):/src" ... fix --apply`, where the
                # image runs as UID 65532) wrote nothing and told a gate it had
                # succeeded.
                emit(
                    f"Error: {filepath}: file is not writable; no changes "
                    "written (make it writable to allow `fix --apply` to "
                    "modify it)"
                )
                had_error = True
                continue
            try:
                _atomic_write(Path(filepath), patched)
            except OSError as e:
                # Any write failure — a link refusal, a full disk, a read-only
                # mount, a directory that vanished — belongs to this file, not
                # to the run. Unwrapped it reached the CLI as a traceback: exit
                # 1 where the contract says 2, every later file in the batch
                # never examined, and the absolute path printed into the log.
                emit(f"Error: {filepath}: {_write_failure(e)}; no changes written")
                had_error = True
                continue
            # The behavior-changing caveats must surface here too, not only on
            # the dry run — nothing forces a dry run first, so a one-shot
            # `fix --apply` would otherwise mutate files silently (issue #428).
            for caveat in caveat_lines(result.caveats):
                emit_styled([(caveat, STYLE_WARN)], color=_stderr_color())
            emit_styled(
                [
                    (f"{filepath}: ", None),
                    (f"applied {len(result.edits)} fix(es)", STYLE_DONE),
                ],
                color=_stderr_color(),
            )
            _emit_by_hand(filepath, result.manual, result.edits)
        else:
            _stdout_print(
                render_file_diff(
                    filepath, text, patched, result.caveats, color=color_enabled()
                ),
                end="",
                flush=True,
            )
            emit(f"{filepath}: {len(result.edits)} fix(es) available")
            _emit_by_hand(filepath, result.manual)

    sys.exit(2 if had_error else 0)


class _CrashRecorder:
    """An ``on_error`` for :func:`run_rules` that reports and remembers a crash.

    Truthy once any rule has raised, so a write path can refuse on it.
    """

    def __init__(self, filepath: str) -> None:
        self._filepath = filepath
        self._count = 0

    def __call__(self, rule_id: str, service_name: str, exc: Exception) -> None:
        self._count += 1
        emit(
            f"Error: {self._filepath}: rule {rule_id} failed on service "
            f"'{service_name}': {type(exc).__name__}: {exc}"
        )

    def __bool__(self) -> bool:
        return self._count > 0


def _is_an_input(
    out_path: Path, paths: Iterable[str], lines: Mapping[str, object]
) -> bool:
    """Whether ``out_path`` is the same file as one a load read.

    The named files, plus every document ``include:`` or ``extends:`` merged
    in, which the line map records as each line's source. ``samefile`` rather
    than a path comparison, so a symlink or a hard link to an input counts.
    """
    if not exists(out_path, unusable=False):
        return False
    inputs = {*paths, *_sources(lines)}
    for candidate in inputs:
        with contextlib.suppress(OSError):
            if os.path.samefile(out_path, candidate):
                return True
    return False


def _init_default_output(group: DocumentGroup) -> Path:
    """Where ``init`` writes when no ``-o`` is given: where ``check`` reads.

    The config beside the Compose file is the one ``check`` looks for first
    (ADR-039), so the baseline lands there. An existing config of either
    spelling in that directory is the target, so the "already exists" guard
    sees it instead of a second spelling being written beside it.
    """
    directory = Path(group.primary).parent
    existing = [directory / name for name in CONFIG_FILENAMES]
    return next((p for p in existing if exists(p)), existing[0])


def _note_config_shadowed(out_path: Path, primary: str) -> None:
    """Say so when a new config beside the file replaces the run directory's.

    Configs do not merge: the nearer one is read in full and the other not at
    all, so writing ``app/.compose-lint.yml`` stops every suppression in
    ``./.compose-lint.yml`` applying to that project.
    """
    if out_path.parent == Path(".") or exists(out_path, unusable=True):
        return
    try:
        shadowed = discover_config_path()
    except UnusablePathError:
        return  # advice only; the write that follows is what matters
    if shadowed is not None:
        emit(
            f"note: {out_path.as_posix()} will be used for {primary} instead of "
            f"{shadowed.as_posix()}; configs do not merge, so its suppressions "
            "no longer apply there"
        )


# `-o -` is stdout, for `init` (the config, and no file is written: ADR-011
# amendment) and for `check` (the report, as with no `--output`). A file
# that is really named `-` is reached as `./-`.
_STDOUT = "-"


def _init_counts(findings: list[Finding]) -> str:
    """How much a baseline suppresses, for the status line that reports it."""
    rule_count = len({f.rule_id for f in findings})
    pair_count = len({(f.rule_id, f.service) for f in findings})
    return f"{pair_count} suppression(s) across {rule_count} rule(s)"


def _print_init_config(named: str, findings: list[Finding]) -> NoReturn:
    """Finish ``init -o -``: the config on stdout, the status line on stderr.

    Stdout carries the config and nothing else, the rule ``check --format
    json`` and the ``fix`` diff already keep, so ``init FILE -o - > PATH``
    leaves exactly the file ``init FILE -o PATH`` writes. It is the same text
    from the same renderer. A name from the Compose file reaches it only
    through the YAML emitter, which escapes what a terminal would act on.

    There is no file here, so nothing the write path guards applies: no
    "already exists" refusal, which is why ``--force`` has nothing to do and
    is ignored, no read-only check, and no note about a config this one would
    take over from. A clean file prints nothing, as it writes nothing on disk.
    """
    if not findings:
        emit(f"{named}: no findings; nothing to suppress, no config printed")
        sys.exit(0)
    stream = sys.stdout
    if isinstance(stream, io.TextIOWrapper) and not stream.isatty():
        # The file `init` writes has the renderer's line endings as they are.
        # A redirect gets the same bytes; left alone, a Windows stream would
        # turn each one into CRLF.
        stream.reconfigure(newline="\n")
    _stdout_print(render_config(findings), end="", flush=True)
    emit(f"printed a config with {_init_counts(findings)} to stdout")
    sys.exit(0)


def _init_discovered(args: argparse.Namespace, selection: Selection) -> str:
    """The one project ``init`` found when no file was named, or exit 2.

    ``init`` with no ``FILE`` and no ``-f`` looks where ``check`` looks: the
    working directory, for the four standard names, or for the list a
    ``COMPOSE_FILE`` there selects (ADR-011 amendment). It writes one config,
    so it takes one project. Compose would pick one of two standard-named
    files and ``check`` grades both, so a config written from either leaves
    ``check`` reporting the other; the user is told to name the file.

    The project has to start in the working directory too, because the
    config goes beside its first file and nothing here was named.
    """
    if not selection.groups:
        _exit_2_with_envelope(args, _nothing_to_lint(selection), gaps=selection.gaps)
    if len(selection.groups) > 1:
        found = ", ".join(group.primary for group in selection.groups)
        emit(
            f"Error: init found more than one Compose file here: {found}. "
            "It writes one config for one project, so name the file: pass "
            "FILE, or -f for each file of one project"
        )
        sys.exit(2)
    (group,) = selection.groups
    beside = Path(group.primary).parent
    if beside != Path("."):
        # A `COMPOSE_FILE` list may start in another directory, and the
        # config is written beside the first file. With no file named, that
        # is a write somewhere the user did not point at, chosen by a `.env`
        # (and, through a linked directory, into any part of the
        # repository). Naming a file is how the user says so.
        emit(
            f"Error: init found {group.primary}, which is not in the current "
            f"directory; {ENV_FILENAME} selects it. The config would be "
            f"written in {beside.as_posix()}/. Name the file to do that: "
            "pass FILE, or -f for each file of one project"
        )
        sys.exit(2)
    emit(f"note: no file was named, so init uses {group.primary}, found here")
    return group.primary


def _run_init(args: argparse.Namespace) -> NoReturn:
    """Run the `init` operation (ADR-011).

    Lint a single Compose file with no existing config (raw findings) and write
    a starter ``.compose-lint.yml`` whose entries the user triages. Refuses to
    clobber an existing config without ``--force``. Status goes to stderr; the
    artifact lands on disk, or on stdout for ``-o -``, where it is the only
    thing written there on any path through this function. Exit 0 on a
    successful write (or when there is nothing to suppress), 2 on usage/parse
    error or overwrite-without-force — findings are the input here, not the
    failure signal.

    The file is planned and loaded the way ``check`` plans and loads it: the
    sibling override is merged (ADR-025), the ``.env`` may select the
    documents (ADR-026), and ``env_file:`` targets are read (ADR-027). A
    baseline that graded the raw file left ``check`` red on the first stack
    with an override, which is the opposite of what a baseline is for.
    """
    # A named file is never dropped (ADR-026 §4), so the plan has exactly one
    # group; its primary may differ from FILE when COMPOSE_FILE orders the
    # project differently, in which case the note above says so.
    selection = _plan(args, [args.file] if args.file is not None else [])
    if args.file is None and not args.project_files:
        named = _init_discovered(args, selection)
    else:
        # What the user named, for messages about it: FILE, or the first -f
        # file.
        named = args.file if args.file is not None else args.project_files[0]
    if not selection.groups:
        # FILE was refused (a link leaving its own directory), so there is
        # nothing to baseline; say why, and exit as `check` would.
        _exit_2_with_envelope(args, f"{named} was not linted", gaps=selection.gaps)
    (group,) = selection.groups
    for env_path, message in selection.gaps:
        _report_coverage_gaps(
            env_path, (message,), fatal=False, remedy=_INIT_GAP_REMEDY
        )
    use_env = not args.no_env
    try:
        if group.overlays:
            merged = load_merged(
                list(group.paths), use_env=use_env, env_dir=group.env_dir
            )
            data, lines, gaps = merged.data, merged.lines, merged.gaps
            env_values = merged.env_values
            overlays = list(group.overlays)
            why = _why_merged(overlays, group.reason)
            emit(
                f"note: {group.primary}: merged {', '.join(overlays)} before "
                f"linting, {why}. Suppressions describe the combined configuration."
            )
        else:
            loaded = load_compose_full(
                group.primary, use_env=use_env, env_dir=group.env_dir
            )
            data, lines, gaps = loaded.data, loaded.lines, loaded.gaps
            env_values = loaded.env_values
    except ComposeNotApplicableError as e:
        # v1 / fragment file: skipped, not an error (ADR-013). Nothing to lint,
        # so nothing to bootstrap. Must precede the ComposeError clause below —
        # it is a subclass.
        emit(f"{named}: {e}")
        sys.exit(0)
    except (FileNotFoundError, ComposeError) as e:
        _report_parse_error(named, e)
        sys.exit(2)

    # Not the gate (that is `check`), so a gap is reported and not fatal, as
    # `fix` does — but it is said, because a suppression cannot be written for
    # a finding that was never seen.
    _report_coverage_gaps(group.primary, gaps, fatal=False, remedy=_INIT_GAP_REMEDY)
    service_env_files = (
        resolve_env_files(data, Path(group.primary).absolute().parent)
        if use_env
        else {}
    )
    for note in describe_unread(service_env_files):
        emit(f"note: {group.primary}: {note}")

    crashed = _CrashRecorder(group.primary)
    try:
        findings = run_rules(
            data,
            lines,
            env_files=service_env_files,
            on_error=crashed,
            env_values=env_values,
        )
    except FindingLimitError as limit:
        # A baseline suppresses every finding; one written over part of them
        # leaves the next `check` failing on the rest.
        emit(f"Error: {group.primary}: {limit} No baseline written.")
        sys.exit(2)
    if crashed:
        # A baseline is a suppression for every finding, so the crashed rule's
        # findings would be the ones missing — and the next `check`, which
        # holds at exit 2 on the same crash, is where that surfaces.
        emit(f"Error: {group.primary}: a rule failed; no baseline written")
        sys.exit(2)
    if args.output == _STDOUT:
        _print_init_config(named, findings)
    try:
        out_path = (
            Path(args.output)
            if args.output is not None
            else _init_default_output(group)
        )
    except UnusablePathError as e:
        emit(f"Error: {e}; no config written")
        sys.exit(2)
    if not findings:
        emit(f"{named}: no findings; nothing to suppress, not writing {out_path}")
        sys.exit(0)
    try:
        present = exists(out_path)
    except UnusablePathError as e:
        emit(f"Error: {e}; no config written")
        sys.exit(2)

    if _is_an_input(out_path, group.paths, lines):
        # Before the --force check, because --force means "replace my config",
        # not "replace my Compose file": `init compose.yml -o compose.yml
        # --force` wrote the baseline over the file it had just read.
        emit(
            f"Error: {out_path} is one of the files it read; choose another output path"
        )
        sys.exit(2)
    # Refuse only when we would actually write: a parse error or a clean file
    # above already exited, so reaching here means there is a config to land.
    # Protect deliberate human suppression decisions from a silent clobber.
    if present and not args.force:
        emit(f"Error: {out_path} already exists; pass --force to overwrite")
        sys.exit(2)

    if _refuses_write(out_path):
        # --force overrides the "already exists" refusal above; it does not
        # override the file's own mode. `fix --apply` has always honoured this
        # and the init path did not, so the one file whose contents decide
        # which rules are suppressed was the one without the guard.
        emit(
            f"Error: {out_path} is not writable; "
            "make it writable to allow `init --force` to replace it"
        )
        sys.exit(2)

    if args.output is None:
        _note_config_shadowed(out_path, group.primary)

    existed = present
    try:
        _atomic_write(out_path, render_config(findings))
    except OSError as e:
        emit(f"Error: {out_path}: {_write_failure(e)}")
        sys.exit(2)
    if not existed:
        # _atomic_write carries over an existing file's mode but a fresh file
        # inherits mkstemp's restrictive 0600. A config meant to be committed and
        # read in CI wants the usual 0644; best-effort, never fatal.
        with contextlib.suppress(OSError):
            out_path.chmod(0o644)

    emit(f"wrote {out_path} with {_init_counts(findings)}")
    sys.exit(0)
