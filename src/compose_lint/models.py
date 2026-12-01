"""Core data models for compose-lint findings and rule metadata."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import datetime


class Severity(enum.Enum):
    """Severity levels for lint findings, ordered by rank."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank() >= other._rank()

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank() > other._rank()

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank() <= other._rank()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank() < other._rank()

    def _rank(self) -> int:
        ranks = {
            Severity.LOW: 0,
            Severity.MEDIUM: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }
        return ranks[self]


class DiagnosticKind(enum.Enum):
    """What kind of thing a run-level diagnostic reports (ADR-015).

    A closed set, carried verbatim as ``kind`` on every JSON ``errors[]`` /
    ``warnings[]`` entry and as ``descriptor.id`` on every SARIF
    ``toolExecutionNotification``. A consumer that wants "fail only on gaps"
    matches this field; before it existed the only option was to regex the
    message text, which made prose a de-facto API -- the failure ADR-024
    removed from results. Each value is assigned where the condition is
    detected, never inferred from the message.
    """

    # A file that could not be read or parsed as a Compose document.
    PARSE = "parse"
    # An `include:` or cross-file `extends:` that could not be followed, a
    # `.env` Compose reads that could not be, or a refused `COMPOSE_FILE` list,
    # so part of the stack was never linted or graded (exit 2, unless waived).
    COVERAGE_GAP = "coverage_gap"
    # A rule raised; its findings for that document are missing. As a SARIF
    # warning, a rule's fixer raised: the finding ships without its suggested
    # change, and the exit code is unaffected.
    RULE_CRASH = "rule_crash"
    # Run-level, not about one file: no Compose files found, a configuration
    # error, output truncation. `Diagnostic.file` is "" for these.
    RUN = "run"
    # An `env_file:` target was refused or could not be read, so the keys it
    # supplies were not graded. Warning only. (The `.env` and `COMPOSE_FILE`
    # cases were warnings too until they became coverage gaps.) In 1.2 it
    # also covered a job with `extends:`, since resolved, and the hooks and
    # jobs of a document past the unit bound, since refused (ADR-040). From
    # the release after 1.9.0 it covers a `.env` or an override that is a
    # named pipe, on its runway to a coverage gap (`AnnouncedGap`).
    UNREAD_INPUT = "unread_input"


class AnnouncedGap(str):
    """A coverage gap in the release before it is enforced.

    A new coverage-gap condition turns a run that passed into one that exits
    2, and ``--fail-on`` cannot absorb it, so it is announced one release
    ahead (ADR-036): reported as an ``unread_input`` warning that changes no
    exit code, then enforced in the next MINOR. A gap carrying this type is
    in that first release. Enforcing it is deleting the wrapper at the place
    that makes it.
    """


# The release that enforces what this one announces. 1.9.1 carried the
# warnings first and named 1.10.0. It moved one release later so the warnings
# are out for a full release before an exit code changes; a later date only
# delays a tightening (#1424).
ENFORCED_IN = "1.11.0"


def announced(message: str) -> AnnouncedGap:
    """``message`` as an announced gap, naming the release that enforces it."""
    return AnnouncedGap(
        f"{message} compose-lint {ENFORCED_IN} reports this as a coverage gap (exit 2)."
    )


@dataclass(frozen=True)
class Diagnostic:
    """One entry on the machine-readable error or warning channel.

    ``file`` is the document the diagnostic is about, or ``""`` for a
    run-level one -- that empty string is contract, not a placeholder: JSON
    consumers see ``file: ""`` and SARIF omits ``locations`` entirely rather
    than resolving the empty path to the working directory.
    """

    file: str
    message: str
    kind: DiagnosticKind


@dataclass(frozen=True)
class RuleMetadata:
    """Metadata describing a lint rule."""

    id: str
    name: str
    description: str
    severity: Severity
    references: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    """A single lint finding reported by a rule."""

    rule_id: str
    severity: Severity
    service: str
    message: str
    line: int | None = None
    fix: str | None = None
    references: list[str] = field(default_factory=list)
    suppressed: bool = False
    # The reason the config wrote, and nothing else: JSON's
    # `suppression_reason` and SARIF's `justification` are present only when
    # a person gave one (ADR-015), so an auditor can tell a written reason
    # from none.
    suppression_reason: str | None = None
    # How the finding came to be suppressed, for the human report: "disabled
    # in <config>" or "excluded for service 'x' in <config>". Never serialized
    # as a reason; it used to be substituted for a missing one.
    suppressed_by: str | None = None
    # The `expires:` date on the config entry that suppresses this finding,
    # when it gave one (ADR-041). Present only on a suppressed finding.
    suppression_expires: datetime.date | None = None
    # The `expires:` date of a config entry that would have suppressed this
    # finding and has passed (ADR-041). Present only on a finding that is not
    # suppressed, which is the point: it counts toward `--fail-on` again, and
    # the date says why a finding that passed yesterday fails today.
    suppression_expired: datetime.date | None = None
    # The rule's own severity, recorded when `.compose-lint.yml` re-graded this
    # finding. `enabled: false` and `exclude_services` both leave a visible
    # record (a SUPPRESSED marker and a reason); `severity:` left none, so a
    # config could quietly downgrade a CRITICAL below the gate and the output
    # gave a reader no way to tell it apart from a rule that never fired that
    # hard. None means the rule's declared severity is what is shown.
    severity_overridden_from: Severity | None = None
    # The specific thing this finding is about, when a rule can fire more than
    # once for one service — the port spec, the device path, the mounted
    # source. It is the finding's *identity*, not its prose: SARIF
    # fingerprints are built from it so that rewording a message never
    # orphans a consumer's alerts (ADR-024). Rules that fire at most once per
    # service leave it None; `(file, rule, service)` already distinguishes
    # those. tests/test_finding_identity.py fails if a rule needs one and
    # does not set it.
    evidence: str | None = None
    # Where a mount lands in the container, for a rule whose evidence is the
    # host side of a mount (CL-0001, CL-0013, CL-0016, CL-0025): the target
    # Compose itself identifies a mount by, cleaned the way Compose cleans a
    # volume target. It completes the identity, because one host source can be
    # mounted at two targets and `evidence` alone made those one alert (#1208).
    # Never serialized; only the SARIF fingerprint reads it, and only when set,
    # so every other rule's fingerprint is unchanged (ADR-024 amendment).
    target: str | None = None
    # The file this finding's evidence was written in, when a run merged more
    # than one document (a base file plus its `compose.override.yml`) and that
    # file is not the one named in the report. None on a single-file run, which
    # is every run today, so no existing output shape changes.
    source_file: str | None = None
    # Whether `source_file` names a Compose *document* this run graded. False
    # when the evidence lives in a file the run merely read -- an `env_file:`
    # target, whose lines are deployed values rather than document text. The
    # text formatter never excerpts one: a credential rule's finding is about
    # the key, and printing the line would print the value the rule exists to
    # keep out of every output surface (ADR-027 §5). Deliberately not emitted
    # in JSON or SARIF -- it describes where the tool may look, not anything a
    # consumer grades, so the output contract does not move.
    source_is_document: bool = True
    # Where `message` and `fix` quote text from the document, as (start, end)
    # offsets: what a rule passed through `compose_lint._doc_text.mark`. The
    # engine replaces a `.env` value inside these spans far more readily than
    # in the rule's own words around them. Bookkeeping, not part of what a
    # finding says: never serialized, and two findings that read the same
    # compare equal whatever was marked.
    message_spans: tuple[tuple[int, int], ...] = field(
        default=(), compare=False, repr=False
    )
    fix_spans: tuple[tuple[int, int], ...] = field(
        default=(), compare=False, repr=False
    )


@dataclass(frozen=True)
class TextEdit:
    """A single text replacement produced by a rule's fixer (see ADR-014).

    Positions are 1-indexed and the region ``[start, end)`` is half-open,
    following the SARIF region convention. A zero-width region
    (``start == end``) is a pure insertion; an empty ``replacement`` is a pure
    deletion. ``caveat``, when set, names a runtime-behavior change the edit
    introduces and is surfaced in the dry-run diff and SARIF output.
    """

    start_line: int
    start_col: int
    end_line: int
    end_col: int
    replacement: str
    caveat: str | None = None


@dataclass(frozen=True)
class FixRefusal:
    """A fixer's refusal that the user needs a reason for (ADR-014).

    A fixer returns ``None`` when a finding is simply outside what it edits
    (flow style, a shape it does not recognise), and the manual-review count
    says enough. It returns this instead when the finding looks fixable and
    the refusal is the safety property: without the reason, the count reads
    as a fixer that gave up, and hand-editing the same change discards the
    guard. ``reason`` completes "<rule> on '<service>': ..." in the note.
    """

    reason: str
