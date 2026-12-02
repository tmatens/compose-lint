"""SARIF 2.1.0 formatter for GitHub Code Scanning integration."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePath
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_from_bytes

from compose_lint import __version__
from compose_lint._env_quote import quote as quote_env_values
from compose_lint._lines import split_lines
from compose_lint._report_path import is_outside, report_path
from compose_lint.attack import (
    ATTACK_TAXONOMY_GUID,
    ATTACK_URL,
    ATTACK_VERSION,
    RULE_TECHNIQUES,
    all_techniques,
)
from compose_lint.models import Diagnostic, DiagnosticKind, Severity
from compose_lint.rules import get_registered_rules
from compose_lint.standards import rule_tags

if TYPE_CHECKING:
    from collections.abc import Sequence

    from compose_lint.models import Finding, TextEdit

# The schema's canonical `$id`, served from the OASIS errata01 OS publication.
# It is an immutable, versioned URL — unlike the previous raw.githubusercontent
# `main`-branch link, which was a mutable ref (and so conflicted with this
# repo's no-mutable-refs principle as well as not being the schema's own `$id`).
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)

# Chosen from measurement: results serialize at roughly 1.2 KB each, and GitHub
# Code Scanning rejects a SARIF document over 10 MB outright — so what an
# uncapped document buys is a run with no artifact at all. 5,000 leaves
# comfortable headroom under that ceiling.
MAX_SARIF_RESULTS = 5000

# Where each rule's page is published (mkdocs `site_url` + `rules/<ID>/`), the
# `helpUri` for a rule whose references carry no URL of their own.
_RULE_DOCS_URL = "https://tmatens.github.io/compose-lint/rules/"

# Symbolic base for relativized artifact URIs. Declared once per run in
# ``originalUriBaseIds`` (pointed at the working directory) and referenced from
# each in-tree ``artifactLocation`` via ``uriBaseId``; GitHub Code Scanning
# resolves the pair to a repo-relative path.
_URI_BASE_ID = "SRCROOT"


def _file_uri(path: PurePath) -> str:
    """An absolute path as a ``file:`` URI, as ``Path.as_uri`` writes it.

    Not ``Path.as_uri`` itself: from Python 3.14 that imports
    ``urllib.request``, which loads ``http.client``, ``socket`` and ``ssl``
    into a process that never opens a connection. This is the construction
    ``as_uri`` used through 3.13, and needs ``urllib.parse`` alone. A name
    byte that is not UTF-8 is percent-encoded as the byte on disk.
    """
    drive = path.drive
    posix = path.as_posix()
    if len(drive) == 2 and drive[1] == ":":
        # A Windows drive letter: file:///C:/dir/file
        prefix, rest = "file:///" + drive, posix[2:]
    elif drive:
        # A UNC share: file://host/share/file
        prefix, rest = "file:", posix
    else:
        prefix, rest = "file://", posix
    return prefix + quote_from_bytes(os.fsencode(rest))


def _working_dir_uri() -> str:
    """The current working directory as a ``file:`` URI with a trailing slash.

    A base URI for relative-reference resolution must end in ``/`` (RFC 3986
    §5.3); :func:`_file_uri` percent-encodes any spaces/Unicode in the path.
    """
    return _file_uri(Path.cwd()) + "/"


def _artifact_location(filepath: str) -> dict[str, Any]:
    """Build a SARIF ``artifactLocation`` with a conformant URI reference.

    SARIF §3.4.1 requires ``uri`` to be a valid RFC-3986 URI reference, and
    GitHub Code Scanning resolves it against the repository root — so emitting a
    raw OS path verbatim is wrong twice over: an absolute path won't resolve on
    GitHub, and a space or non-ASCII byte (``/tmp/my dir/café.yml``) is not a
    legal URI reference. When the file lives under the working directory, emit a
    percent-encoded repo-relative path tagged with the ``SRCROOT`` base id;
    otherwise fall back to an absolute, percent-encoded ``file:`` URI.

    The path is :func:`report_path`'s, the value JSON reports as ``file``
    (#887). The absolute fallback is joined lexically like the relative form,
    rather than resolved through symlinks as it used to be.
    """
    reported = report_path(filepath)
    if not is_outside(reported):
        # A name byte that is not UTF-8 reaches here as a lone surrogate, which
        # a strict encode refuses. Percent-encoding the original byte names the
        # file that is actually on disk, as `_file_uri` below already does.
        return {
            "uri": quote(reported, errors="surrogateescape"),
            "uriBaseId": _URI_BASE_ID,
        }
    return {"uri": _file_uri(Path(reported))}


def _physical_location(filepath: str, line: int | None) -> dict[str, Any]:
    """Build a SARIF ``physicalLocation``, including ``region`` only when known.

    SARIF requires ``region.startLine`` to be >= 1, so a missing or non-positive
    line cannot be expressed as a region. Rather than fabricate ``startLine: 1``
    (which mislocates the result at the top of the file), omit the region
    entirely — a location with only an ``artifactLocation`` is valid and lets a
    consumer attribute the result to the file as a whole.
    """
    location: dict[str, Any] = {"artifactLocation": _artifact_location(filepath)}
    if line is not None and line >= 1:
        location["region"] = {"startLine": line}
    return location


def _logical_locations(finding: Finding) -> list[dict[str, Any]]:
    """Name the service as a SARIF logical location.

    A Compose service is exactly what ``logicalLocation`` is for: a named
    element *within* the artifact, distinct from the file and line it happens
    to occupy. Before this, a Code Scanning user had only the line number to
    tell which of a dozen services a finding belonged to, while a terminal
    user was told outright — the service was in the alert's fingerprint and
    nowhere the reader could see it.

    ``properties`` would also have carried the value, but it is an untyped
    bag; consumers that understand SARIF can act on a logical location.
    """
    if not finding.service:
        return []
    return [
        {
            "name": finding.service,
            "fullyQualifiedName": f"services.{finding.service}",
            "kind": "resource",
        }
    ]


def _result_message(finding: Finding) -> str:
    """The alert title, naming the service the finding is about.

    ``logicalLocations`` is the structured answer, but GitHub renders the
    message as the alert's title and there is no guarantee it surfaces a
    logical location anywhere a reader will look. The service therefore goes
    in the text too — belt and braces, because the title is what a user
    triages from.

    Most rule messages open with "Service ...", so the name is threaded into
    that clause and reads as written prose. The rest are prefixed. A message
    that stops matching the first shape degrades to the second rather than
    losing the service.

    Safe to change now: message text is no longer part of the fingerprint
    (see :func:`_partial_fingerprints`), so wording is free.
    """
    if not finding.service:
        return finding.message
    if finding.message.startswith("Service "):
        return f"Service '{finding.service}' " + finding.message[len("Service ") :]
    return f"Service '{finding.service}': {finding.message}"


def _finding_key(finding: Finding) -> tuple[str, int | None, str, str]:
    """A stable logical identity for matching a finding to its edits.

    Covers rule, line, service, and evidence — ``evidence`` carries the
    specific offending value, so it distinguishes multiple hits of one rule
    on one service. It used to key on the message; prose is no longer part of
    any identity in this module.

    Unlike ``id(finding)`` this survives a finding being copied or
    reconstructed between the ``fixes`` and ``findings`` arguments.
    """
    return (finding.rule_id, finding.line, str(finding.service), finding.evidence or "")


# Fingerprint scheme version. Bump if the inputs below change, so a consumer can
# tell an algorithm change from a genuine new finding.
_FINGERPRINT_KEY = "composeLintFinding/v2"


def _partial_fingerprints(uri: str, finding: Finding) -> dict[str, str]:
    """A stable per-finding fingerprint for GitHub alert dedup/tracking.

    GitHub uses ``partialFingerprints`` to match the *same* alert across
    commits and to deduplicate uploads; without them, repeated SARIF uploads
    create duplicate alerts and lose continuity when code moves.

    The digest covers the finding's logical identity — file, rule, service,
    and ``evidence`` (the specific offending value, which distinguishes
    multiple hits of one rule on one service). It deliberately excludes the
    line number, so an alert survives unrelated line shifts.

    **v1 digested the message instead of ``evidence``, which made prose part
    of the API.** Rewording a rule's message — a typo fix, a clarification —
    changed the digest, and every consumer's matching alert was closed and
    reopened as new. Nothing warned about it, and the tool's own docs work
    was the trigger. Identity is now structured data only; messages are free
    to change (ADR-024).

    The key is versioned precisely so this transition is legible: a consumer
    sees ``composeLintFinding/v2`` and can tell an algorithm change from a
    genuine new finding. The v1 -> v2 move re-keys every existing alert once.

    ``tests/test_finding_identity.py`` enforces the obligation this creates:
    a rule that can fire more than once per service must set ``evidence``,
    or its findings collide into one alert and the rest are never shown.
    Optional in base SARIF; emitting it is additive to the contract
    (ADR-015).

    A mount rule's ``evidence`` is the host side, and one host source can be
    mounted at two targets, so those rules also set ``target`` and it joins
    the digest (#1208). It is appended only when set: for every other finding
    the hashed input, and so the fingerprint, is exactly what it was.
    """
    # repr() of the component list is an unambiguous, collision-safe
    # serialization (it escapes embedded quotes), so distinct findings
    # cannot alias by component-boundary coincidence.
    parts = [uri, finding.rule_id, str(finding.service), finding.evidence or ""]
    if finding.target is not None:
        parts.append(finding.target)
    digest = hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()
    return {_FINGERPRINT_KEY: digest}


# GitHub Code Scanning security-severity mapping (numeric).
# Over 9.0 = critical, 7.0-8.9 = high, 4.0-6.9 = medium, 0.1-3.9 = low.
_SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


# The tool's notification catalogue (SARIF §3.19.24). Each
# toolExecutionNotification names one of these through `descriptor.id`, so the
# closed set of `DiagnosticKind` values reaches SARIF as the same strings the
# JSON envelope's `kind` carries. A `descriptor` reference is what the format
# provides for "which category of notification is this" — `properties` would
# also have held the value, but it is an untyped bag a consumer cannot resolve
# — and the spec expects the reference to resolve to a descriptor in the
# driver, hence the catalogue rather than a bare id (ADR-015).
_NOTIFICATION_DESCRIPTORS: list[dict[str, Any]] = [
    {
        "id": DiagnosticKind.PARSE.value,
        "shortDescription": {
            "text": "A file could not be read or parsed as a Compose document."
        },
    },
    {
        "id": DiagnosticKind.COVERAGE_GAP.value,
        "shortDescription": {
            "text": (
                "Part of the stack could not be read or graded (an include: or "
                "extends: that could not be followed, an unreadable .env, a "
                "refused COMPOSE_FILE, the findings limit, and the rest listed "
                "in docs/compatibility.md), so it was not linted."
            )
        },
    },
    {
        "id": DiagnosticKind.RULE_CRASH.value,
        "shortDescription": {
            "text": (
                "A rule raised while checking a service; its findings for "
                "that document are missing. As a warning, a rule's fixer "
                "raised: the finding is reported without a suggested change."
            )
        },
    },
    {
        "id": DiagnosticKind.UNREAD_INPUT.value,
        "shortDescription": {
            "text": (
                "An env_file: target was refused or could not be read, so the "
                "keys it supplies were not graded."
            )
        },
    },
    {
        "id": DiagnosticKind.RUN.value,
        "shortDescription": {
            "text": (
                "A run-level condition: no Compose files found, a "
                "configuration error, or output truncation."
            )
        },
    },
]


def truncation_notice(total_results: int) -> Diagnostic | None:
    """The run-level diagnostic a truncated SARIF document carries, or None.

    Owned here because the truncation is: :func:`build_sarif_log` is what
    drops results past :data:`MAX_SARIF_RESULTS`, so it is what says so in
    the document. The CLI calls this too, for the stderr line, and passes
    nothing extra to the log — the same event used to be recorded twice, once
    by each side with different wording.
    """
    omitted = total_results - MAX_SARIF_RESULTS
    if omitted <= 0:
        return None
    return Diagnostic(
        file="",
        message=(
            f"SARIF output truncated to {MAX_SARIF_RESULTS} of {total_results} "
            f"findings ({omitted} omitted) to stay within the size a consumer "
            "will accept; re-run with --format json for the complete set"
        ),
        kind=DiagnosticKind.RUN,
    )


def _notification(diagnostic: Diagnostic, level: str) -> dict[str, Any]:
    """One ``toolExecutionNotification``.

    A run-level diagnostic (``file == ""``) carries no ``locations`` at all.
    ``_artifact_location("")`` used to resolve the empty path to the working
    directory and report the run's failure as if a directory were the broken
    artifact; there is no artifact, so nothing is said about one.
    """
    notification: dict[str, Any] = {
        "level": level,
        "descriptor": {"id": diagnostic.kind.value},
        # A diagnostic can name a substituted reference; see _env_quote.
        "message": {"text": quote_env_values(diagnostic.message)},
    }
    if diagnostic.file:
        notification["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": _artifact_location(diagnostic.file),
                },
            },
        ]
    return notification


def _build_attack_taxonomy() -> tuple[dict[str, Any], dict[str, int]]:
    """The ATT&CK taxonomy component, plus technique id -> taxa index.

    Emitted as a SARIF ``toolComponent`` under ``run.taxonomies`` so consumers
    can pivot findings onto ATT&CK without parsing prose. Rules link to it with
    ``relationships`` of kind ``relevant`` — deliberately not ``equal``: the
    rule flags a misconfiguration whose remediation *mitigates* the technique,
    which is a weaker and more honest claim than identity.
    """
    techniques = all_techniques()
    taxa_index = {technique.id: i for i, technique in enumerate(techniques)}
    taxonomy = {
        "name": "MITRE ATT&CK",
        "version": ATTACK_VERSION,
        "guid": ATTACK_TAXONOMY_GUID,
        "informationUri": ATTACK_URL,
        "organization": "MITRE",
        "shortDescription": {
            "text": (
                "MITRE ATT&CK techniques whose mitigation each rule supports. "
                "compose-lint performs static analysis, so these are mitigation "
                "coverage, not detections."
            )
        },
        "isComprehensive": False,
        "taxa": [
            {
                "id": technique.id,
                "name": technique.name,
                "shortDescription": {
                    "text": (
                        f"{technique.name} ({technique.tactic})"
                        + (
                            " — Enterprise/Linux technique, not on the "
                            "Containers matrix"
                            if technique.enterprise
                            else ""
                        )
                    )
                },
                "helpUri": technique.url,
            }
            for technique in techniques
        ],
    }
    return taxonomy, taxa_index


def _build_rules(
    severity_overrides: dict[str, Severity] | None = None,
    taxa_index: dict[str, int] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Build SARIF rule definitions from the rule registry.

    Returns the rules array and a mapping of rule ID to index.

    ``severity_overrides`` (from ``.compose-lint.yml``) is resolved into each
    descriptor's ``defaultConfiguration.level`` and ``properties.security-severity``
    so the rule's advertised severity matches the per-result ``level`` the engine
    already overrides. GitHub Code Scanning derives an alert's severity column
    from the *rule's* ``security-severity``, so without this an override to e.g.
    ``critical`` still showed Medium in GitHub and the JSON/SARIF disagreed on the
    same finding (issue #279 S-b).
    """
    overrides = severity_overrides or {}
    taxa_index = taxa_index if taxa_index is not None else {}
    rules: list[dict[str, Any]] = []
    index_map: dict[str, int] = {}

    for cls in get_registered_rules():
        rule = cls()
        meta = rule.metadata
        index_map[meta.id] = len(rules)
        severity = overrides.get(meta.id, meta.severity)

        rule_obj: dict[str, Any] = {
            "id": meta.id,
            "name": meta.name,
            "shortDescription": {"text": meta.name},
            "fullDescription": {"text": meta.description},
            "defaultConfiguration": {
                "level": _SARIF_LEVEL[severity],
            },
            "properties": {
                "security-severity": _SECURITY_SEVERITY[severity],
            },
        }

        # The CIS, OWASP and ATT&CK mapping as tags, which is the only form
        # GitHub Code Scanning filters on: it does not read `relationships`
        # or `taxonomies`. Informational, not contract (ADR-043). Not an
        # input to `partialFingerprints`, so tagging re-keys no alert.
        tags = rule_tags(meta.id)
        if tags:
            rule_obj["properties"]["tags"] = tags

        if meta.references:
            # SARIF 2.1.0 declares helpUri with "format": "uri"; a CIS benchmark
            # reference is free-text prose, not a URI, and strict validators /
            # GitHub Code Scanning reject or ignore a non-URI helpUri. Use the
            # first reference that looks like a URL (issue #279 S-a). A rule that
            # cites only prose links its own published page instead, so every
            # Code Scanning alert has a "learn more" link (#888); the prose
            # still appears in help.text.
            help_uri = next(
                (r for r in meta.references if r.startswith(("http://", "https://"))),
                f"{_RULE_DOCS_URL}{meta.id}/",
            )
            rule_obj["helpUri"] = help_uri
            help_lines = [meta.description, "", "References:"]
            help_lines.extend(f"- {ref}" for ref in meta.references)
            rule_obj["help"] = {"text": "\n".join(help_lines)}

        techniques = RULE_TECHNIQUES.get(meta.id, ())
        if techniques:
            rule_obj["relationships"] = [
                {
                    "target": {
                        "id": technique.id,
                        "index": taxa_index[technique.id],
                        "toolComponent": {
                            "name": "MITRE ATT&CK",
                            "guid": ATTACK_TAXONOMY_GUID,
                        },
                    },
                    "kinds": ["relevant"],
                }
                for technique in techniques
            ]

        rules.append(rule_obj)

    return rules, index_map


def _utf16_column(lines: Sequence[str] | None, line: int, column: int) -> int:
    """``column`` (1-indexed code points on ``line``) in UTF-16 code units.

    The log declares ``columnKind: utf16CodeUnits``: the unit JavaScript
    consumers (Code Scanning, the VS Code SARIF viewer) index strings in, and
    the only one that places a region correctly for them after a character
    outside the Basic Multilingual Plane. Counted in code points, an edit on a
    line holding an emoji landed one column short per emoji.
    """
    if lines is None or not 1 <= line <= len(lines):
        return column
    before = lines[line - 1][: column - 1]
    return 1 + len(before.encode("utf-16-le")) // 2


def _build_fix(
    edits: list[TextEdit], filepath: str, lines: Sequence[str] | None = None
) -> dict[str, Any]:
    """Build one SARIF ``fix`` object from a finding's :class:`TextEdit`s.

    Each edit becomes a ``replacement``: ``TextEdit``'s half-open, 1-indexed
    ``[start, end)`` region maps directly onto SARIF's ``deletedRegion`` (whose
    ``endColumn`` is likewise the column *after* the region), so no coordinate
    translation is needed. A non-empty ``replacement`` supplies
    ``insertedContent``; a pure deletion omits it. Any per-edit ``caveat``
    becomes the fix's ``description`` so a SARIF consumer sees the
    behavior-changing warning the dry-run diff shows.
    """
    replacements: list[dict[str, Any]] = []
    caveats: list[str] = []
    for edit in edits:
        replacement: dict[str, Any] = {
            "deletedRegion": {
                "startLine": edit.start_line,
                "startColumn": _utf16_column(lines, edit.start_line, edit.start_col),
                "endLine": edit.end_line,
                "endColumn": _utf16_column(lines, edit.end_line, edit.end_col),
            },
        }
        if edit.replacement:
            replacement["insertedContent"] = {"text": edit.replacement}
        replacements.append(replacement)
        if edit.caveat and edit.caveat not in caveats:
            caveats.append(edit.caveat)

    fix: dict[str, Any] = {
        "artifactChanges": [
            {
                "artifactLocation": _artifact_location(filepath),
                "replacements": replacements,
            },
        ],
    }
    if caveats:
        fix["description"] = {"text": " ".join(caveats)}
    return fix


def format_findings(
    findings: list[Finding],
    filepath: str,
    fixes: Sequence[tuple[Finding, list[TextEdit]]] | None = None,
    text: str | None = None,
) -> list[dict[str, Any]]:
    """Format findings as SARIF result objects.

    ``text`` is the file the fixes were computed against; with it, their
    columns are converted to UTF-16 code units, the ``columnKind`` the log
    declares.

    When ``fixes`` is given (each entry pairs a finding with the edits a fixer
    produced for it, e.g. ``FixResult.fixed_edits``), the matching result gains a
    schema-valid ``fixes[]`` carrying the concrete ``artifactChanges``. Findings
    without structured edits, and every finding when ``fixes`` is ``None``, keep
    the human-readable ``properties.fix`` guidance string and nothing more. The
    caller gates whether to pass ``fixes`` at all (experimental until the ``fix``
    feature is promoted), so the default output shape is unchanged.
    """
    # The fix engine's own line space, so a column is read on the line it was
    # computed against.
    source_lines = split_lines(text) if text is not None else None
    _taxonomy, taxa_index = _build_attack_taxonomy()
    rules, index_map = _build_rules(taxa_index=taxa_index)
    results: list[dict[str, Any]] = []
    # Match edits to findings on a stable logical key rather than id(): the CLI
    # happens to pass the same list objects to both calls today, but any future
    # refactor that copies or reconstructs findings would silently drop every
    # fix. Genuinely-identical findings would share edits, which is correct.
    # (issue #279 S-c)
    edits_by_finding = {
        _finding_key(finding): edits for finding, edits in (fixes or [])
    }

    for f in findings:
        # A merged run grades more than one document, and `f.line` is a line in
        # whichever one supplied the evidence. Pointing every result at
        # `filepath` made Code Scanning annotate an unrelated line of the base
        # file. Only findings that came from elsewhere carry `source_file`, so
        # single-file runs — and every base-file finding in a merged run — keep
        # the URI they had, and with it their partialFingerprints (ADR-024).
        #
        # Naming a file that is not in the repository is safe: an overlay is
        # commonly gitignored, so this URI can be unresolvable against the
        # commit. Verified against real Code Scanning — every result survived
        # ingestion with no analysis warning and the alert stayed queryable at
        # the overlay's path (`sarif-ingestion.yml`, which re-checks it weekly).
        #
        # Known limitation, accepted: GitHub renders source previews from the
        # commit tree, so an alert on an untracked path shows its location
        # without a code snippet, and can never appear as a PR diff annotation.
        # That degrades a panel; it does not lose a finding, which is the
        # failure that would have been silent. It also needs an overlay
        # generated during the build to arise at all — a gitignored overlay is
        # absent from a CI checkout, so compose-lint never merges one there.
        result_path = f.source_file or filepath
        physical_location = _physical_location(result_path, f.line)
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": _result_message(f)},
            "locations": [
                {
                    "physicalLocation": physical_location,
                    **(
                        {"logicalLocations": logical}
                        if (logical := _logical_locations(f))
                        else {}
                    ),
                }
            ],
            "partialFingerprints": _partial_fingerprints(
                physical_location["artifactLocation"]["uri"], f
            ),
        }

        # ruleIndex must identify the descriptor the result refers to (SARIF
        # §3.52.5). Emit it only when the rule is actually in the registry;
        # defaulting to 0 would point an unregistered rule at CL-0001 while
        # ruleId named the real one — a self-contradiction.
        if f.rule_id in index_map:
            result["ruleIndex"] = index_map[f.rule_id]

        if f.fix:
            result["properties"] = {"fix": f.fix}

        edits = edits_by_finding.get(_finding_key(f))
        if edits:
            result["fixes"] = [_build_fix(edits, filepath, source_lines)]

        if f.severity_overridden_from is not None:
            props = result.setdefault("properties", {})
            props["severityOverriddenFrom"] = f.severity_overridden_from.value

        if not f.suppressed and f.suppression_expired is not None:
            props = result.setdefault("properties", {})
            props["suppressionExpired"] = f.suppression_expired.isoformat()

        # Every result carries `suppressions`, empty when the finding is not
        # suppressed. SARIF §3.27.23 requires the property to be null on every
        # result in a run or non-null on every one, so that a consumer can
        # tell "not suppressed" from "no suppression information" by reading
        # any single result. compose-lint evaluates every finding against the
        # config, so the answer is always available. Emitting the array only
        # on suppressed results broke that rule in any run that suppressed
        # something (#1207).
        suppressions: list[dict[str, Any]] = []
        if f.suppressed:
            suppression: dict[str, Any] = {"kind": "external"}
            # SARIF's `justification` is optional; one the tool wrote itself
            # is indistinguishable from a person's (ADR-015, #888).
            if f.suppression_reason is not None:
                suppression["justification"] = f.suppression_reason
            # SARIF's suppression object has no expiry field, so the date
            # goes in its property bag (ADR-041 §6).
            if f.suppression_expires is not None:
                suppression["properties"] = {
                    "expires": f.suppression_expires.isoformat()
                }
            suppressions.append(suppression)
        result["suppressions"] = suppressions

        results.append(result)

    return results


_TRUNCATION_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def _most_severe(
    results: list[dict[str, Any]], severities: Sequence[Severity] | None
) -> list[dict[str, Any]]:
    """The :data:`MAX_SARIF_RESULTS` results to keep, in their original order.

    Kept by severity, critical first and suppressed results last, so the
    alerts that matter are not the ones dropped: in file and line order a
    critical late in a large batch fell off while lows before it stayed. Ties
    keep emission order, and so does the output, so a kept set reads like an
    untruncated one.
    """
    if severities is None or len(severities) != len(results):
        return results[:MAX_SARIF_RESULTS]
    order = sorted(
        range(len(results)),
        key=lambda i: (
            bool(results[i].get("suppressions")),
            _TRUNCATION_RANK.get(severities[i], len(_TRUNCATION_RANK)),
            i,
        ),
    )
    return [results[i] for i in sorted(order[:MAX_SARIF_RESULTS])]


def build_sarif_log(
    all_results: list[dict[str, Any]],
    errors: Sequence[Diagnostic] | None = None,
    severity_overrides: dict[str, Severity] | None = None,
    warnings: Sequence[Diagnostic] | None = None,
    severities: Sequence[Severity] | None = None,
) -> dict[str, Any]:
    """Build a complete SARIF log object.

    ``errors`` become ``level: error`` invocation toolExecutionNotifications
    and mark the invocation unsuccessful, so SARIF consumers (GitHub code
    scanning) can report files that were skipped during the run. ``warnings``
    — a coverage gap waived by ``--allow-partial-coverage`` — become
    ``level: warning`` notifications and leave ``executionSuccessful`` alone.
    Each notification names its :class:`~compose_lint.models.DiagnosticKind`
    in ``descriptor.id``, resolved against the driver's notification
    catalogue.

    ``severity_overrides`` (from ``.compose-lint.yml``) are resolved into the
    rule descriptors so their advertised severity matches the per-result level
    (issue #279 S-b).

    ``severities`` is each result's finding severity, in the same order. A
    result's ``level`` cannot tell critical from high, and truncation keeps the
    most severe results, so the caller supplies it.
    """
    taxonomy, taxa_index = _build_attack_taxonomy()
    rules, _ = _build_rules(severity_overrides, taxa_index)

    # A file can declare many services cheaply through YAML aliases — 1,500 of
    # them in 29 KB — and each one's findings are real. The document that
    # results is not: at ~1.2 KB per result it passes GitHub Code Scanning's
    # 10 MB ceiling, and an artifact that large is *rejected*, so the run shows
    # no alerts at all. Truncating and saying so keeps the artifact usable and
    # keeps the gate honest; silently shipping something the consumer will drop
    # is the same false-clean as producing nothing.
    truncation = truncation_notice(len(all_results))
    results = _most_severe(all_results, severities) if truncation else all_results

    # A warning, not a failure (#888): every finding was graded against
    # --fail-on before any was dropped, so the run completed and its exit code
    # is the one text and JSON report for the same file. Only the document is
    # short, and it says so here.
    working_dir_uri = _working_dir_uri()
    invocation: dict[str, Any] = {
        "executionSuccessful": not errors,
        "workingDirectory": {"uri": working_dir_uri},
    }
    notifications: list[dict[str, Any]] = []
    if truncation is not None:
        notifications.append(_notification(truncation, "warning"))
    notifications.extend(_notification(d, "error") for d in (errors or []))
    notifications.extend(_notification(d, "warning") for d in (warnings or []))
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "compose-lint",
                        "version": __version__,
                        "informationUri": ("https://github.com/tmatens/compose-lint"),
                        "rules": rules,
                        "notifications": _NOTIFICATION_DESCRIPTORS,
                    },
                },
                "taxonomies": [taxonomy],
                "originalUriBaseIds": {_URI_BASE_ID: {"uri": working_dir_uri}},
                "columnKind": "utf16CodeUnits",
                "invocations": [invocation],
                "results": results,
            },
        ],
    }
