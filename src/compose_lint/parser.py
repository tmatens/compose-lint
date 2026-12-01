"""YAML parser for Docker Compose files with line number tracking."""

from __future__ import annotations

import os
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import TYPE_CHECKING, Any

import yaml

from compose_lint._env_file import (
    ENV_FILENAME,
    MAX_ENV_BYTES,
    env_closure,
    env_read_failure,
    parse_env,
    read_env_text,
)
from compose_lint._env_quote import remember as remember_env_values
from compose_lint._limits import (
    MAX_LINE_KEY_CHARS,
    MAX_MERGED_PAIRS,
    MAX_REPEATED_LINES,
    MAX_SCAN_LEN,
    MAX_SERVICES,
    MAX_SUBSTITUTED_TOTAL,
)
from compose_lint._lines import find_ambiguous_break
from compose_lint._merge import (
    Document,
    Merged,
    SourcedLine,
    merge_documents,
    merge_extended,
    merge_service_from,
)
from compose_lint._safe_read import (
    OUT_OF_REACH,
    OutsideProjectError,
    UnsafeFileError,
    containment_root,
    is_dir,
    out_of_reach,
    read_text_bounded,
)
from compose_lint._service_env import project_relative
from compose_lint._units import container_specs, count_units
from compose_lint._yaml_error import describe_yaml_error, guard_scalar_constructors
from compose_lint.config import KNOWN_TOP_LEVEL_KEYS
from compose_lint.models import AnnouncedGap, announced
from compose_lint.rules._interpolation import (
    exceeds_limits,
    reference_names,
    ships_no_literal,
    substitute_defaults,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


class _LinesKey:
    """Sentinel dict key under which a mapping's line map is stashed.

    A unique, non-string object so it can never collide with a YAML scalar key.
    Keying on the literal string ``"__lines__"`` silently dropped a service (or
    any key) genuinely named ``__lines__`` — a security linter skipping a
    service (issue #279 E2).
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return "<__lines__>"


# The single shared sentinel instance used as the line-map key on every mapping.
_LINES = _LinesKey()


class ComposeRefusesGap(str):
    """A coverage gap that Compose also refuses, so the file cannot run as written.

    Most gaps are a limit of compose-lint's reach: a base outside the
    repository, a chain deeper than the bound. Compose resolves those, and
    linting its merged output closes the gap. An ``extends:`` or ``include:``
    whose target does not exist, or that loops, is different: Compose refuses
    the project too,
    so the only remedy is to fix the reference, and the CLI says so instead
    of pointing at merged output there is none of. Measured on Compose 5.7.0
    for every reason marked: a missing in-file target, an in-file cycle, a
    cross-file reference with no ``service:``, a missing file, a file with no
    such service, a cross-file cycle, a missing ``include:`` file, and an
    include cycle.

    A ``str`` so every place that carries, groups or prints gaps is unchanged.
    """

    __slots__ = ()


class ComposeError(Exception):
    """Raised when a file is not a valid Docker Compose file."""


class ComposeFileError(ComposeError):
    """A Compose error attributed to one file in a multi-file load."""

    def __init__(self, path: str | Path, message: str) -> None:
        super().__init__(message)
        self.path = str(path)


class ComposeNotApplicableError(ComposeError):
    """Raised when a file parses as YAML but is not a v2/v3 Compose file.

    Covers Compose v1 files (services declared at top level, no `services:`
    wrapper; Docker retired Compose v1 in 2023) and structural fragments
    (e.g. files holding only `volumes:`, `networks:`, or `x-*` blocks for
    use with `extends:` or `-f` overlays). The CLI maps this to a per-file
    skip with exit 0, distinct from malformed input which still exits 2.
    See ADR-013.
    """

    def __init__(self, message: str, *, reason: str | None = None) -> None:
        super().__init__(message)
        # The descriptive clause without the "Skipped:" framing. A merge set
        # reports these buckets as errors rather than skips (#673), and
        # "Error: ...: Skipped: ..." reads as a contradiction. Carrying the
        # reason separately lets the merge path reframe it without matching
        # on message text — the same reason ComposeFragmentError exists.
        self.reason = reason if reason is not None else message


class ComposeFragmentError(ComposeNotApplicableError):
    """A structural fragment: parses as YAML but carries no `services:` key.

    Its own bucket under ADR-013 so a merge can tell it apart from the
    other not-applicable shapes without matching on message text. Compose
    folds a fragment overlay into its base and deploys the result, so
    :func:`load_merged` merges one instead of discarding the project
    (#671); linted on its own the file is still skipped at exit 0.
    Subclassing keeps every existing `except ComposeNotApplicableError`
    working untouched.
    """


# Keys that v2/v3 Compose places at the top level alongside `services:`.
# A file containing only these (plus any `x-*` extension keys) is treated
# as a structural fragment when `services:` is absent.
_TOP_LEVEL_FRAGMENT_KEYS = frozenset(
    {"version", "name", "volumes", "networks", "configs", "secrets", "include"}
)

# Keys that, when present in a top-level mapping value, identify that
# value as a service definition. Drawn from the v1 Compose schema:
# https://docs.docker.com/reference/compose-file/legacy-versions/. Used
# only for v1 detection — v2/v3 files have a `services:` wrapper and
# never reach this check.
_V1_SERVICE_MARKERS = frozenset(
    {
        "image",
        "build",
        "command",
        "entrypoint",
        "ports",
        "volumes",
        "environment",
        "env_file",
        "depends_on",
        "container_name",
        "restart",
        "links",
        "expose",
        "working_dir",
        "user",
        "cap_add",
        "cap_drop",
        "privileged",
        "read_only",
        "devices",
        "security_opt",
        "network_mode",
        "networks",
        "extends",
    }
)


def _classify_missing_services(data: dict[str, Any]) -> ComposeError:
    """Decide which error subtype to raise when `services:` is absent.

    Returns either a fragment/v1/own-config ComposeNotApplicableError (file
    parses but the linter doesn't apply) or a plain ComposeError (file shape
    is not recognisable as Compose at all). See ADR-013 for the heuristic.
    """

    # `include` pulls services in from other files, so an include-only file is
    # NOT a harmless fragment — treating it as one produces a reassuring clean
    # pass on a deployable stack (issue #516).
    #
    # Since ADR-036 those files are followed, and the caller that can follow
    # them passes `include_resolvable` and never reaches here. This branch is
    # what is left: a caller that gave no directory to resolve against — the
    # string entry point with no `base_dir` — where the references cannot be
    # located at all, let alone read.
    if "include" in data:
        return ComposeError(
            "Not a lintable target: this file's services all come from "
            "'include:', and this run was given no directory to resolve those "
            "paths against. Lint the file by path, or lint the merged output: "
            "docker compose config > merged.yml && compose-lint merged.yml"
        )

    def _is_meta(k: Any) -> bool:
        if k is _LINES:
            return True
        if not isinstance(k, str):
            return False
        return k in _TOP_LEVEL_FRAGMENT_KEYS or k.startswith("x-")

    non_meta = [k for k in data if not _is_meta(k)]
    if non_meta and all(k in KNOWN_TOP_LEVEL_KEYS for k in non_meta):
        reason = (
            "file appears to be a compose-lint config "
            f"(top-level {', '.join(f'{k!r}' for k in sorted(non_meta))} and no "
            "'services:' key), not a Compose file. compose-lint reads its config "
            "via --config; it is not a lint target."
        )
        return ComposeNotApplicableError(f"Skipped: {reason}", reason=reason)
    if not non_meta:
        # Own subtype so a merge can fold the fragment into its base while
        # v1 and own-config stay errors (#671).
        return ComposeFragmentError(
            "Skipped: file appears to be a Compose fragment "
            "(no 'services:' key; only top-level structural keys present). "
            "Fragments are typically merged via `extends:` or `-f` overlays "
            "and have no services to lint on their own."
        )
    if all(
        isinstance(data[k], dict)
        and any(marker in data[k] for marker in _V1_SERVICE_MARKERS)
        for k in non_meta
    ):
        reason = (
            "file appears to be Compose v1 "
            "(services declared at the top level, no 'services:' wrapper). "
            "Docker retired Compose v1 in 2023; compose-lint targets v2/v3. "
            "Migrate the file under a top-level `services:` key to enable linting."
        )
        return ComposeNotApplicableError(f"Skipped: {reason}", reason=reason)
    return ComposeError("Not a valid Compose file: missing 'services' key")


class LineLoader(yaml.SafeLoader):
    """YAML loader that captures line numbers for mapping keys and sequence items.

    Subclasses ``yaml.SafeLoader``, so it inherits the safe constructor set
    and CANNOT instantiate arbitrary Python objects. Static analyzers that
    flag ``yaml.load(...)`` calls below as unsafe are false positives — the
    only overrides here are the mapping and sequence constructors, both of
    which record line numbers and otherwise delegate to the safe loader.

    Mapping line numbers are stored under a private non-string sentinel key
    (``_LINES``) on the dict itself (stripped before returning to callers), so
    they can't collide with a YAML key named ``__lines__``. Sequence line numbers
    can't live on the list (lists don't carry attributes and adding a
    sentinel item would change semantics), so they're stashed on the
    loader instance under ``_seq_lines``, keyed by ``id(list)``. The id
    keys are stable for the lifetime of the load because ``raw`` holds
    references to every constructed list, so nothing is GC'd until
    ``_collect_lines`` finishes.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # id(list) -> {index: line}
        self._seq_lines: dict[int, dict[int, int]] = {}
        # id(mapping) -> {key names carrying `!reset`}. The key is dropped from
        # the mapping (see `_construct_mapping`), so the only record that it was
        # ever written is here. A single file does not need it — a deleted key
        # is simply absent — but a *merge* does: `!reset` deletes the value the
        # other document supplies, and without this the base's value survives a
        # deletion Compose honours.
        self._resets: dict[int, set[str]] = {}
        # id(mapping) -> {key names carrying `!override`}. Like `!reset`, the
        # directive changes how the value *merges* rather than what it is, so a
        # single file needs no record of it — but a merge does: `!override`
        # replaces the other document's value instead of merging with it.
        self._overrides: dict[int, set[str]] = {}
        # Pairs the document's merge keys have copied so far (see
        # `_limits.MAX_MERGED_PAIRS`).
        self._merged_pairs = 0


def _mapping_key(loader: LineLoader, key_node: yaml.Node) -> Any:
    """Construct a mapping key, keeping non-string scalar keys as source text.

    Compose mapping keys (service names and every other key) are always strings;
    ``docker compose config`` keeps a key like ``yes`` or ``123`` verbatim while
    coercing only boolean-typed *values*. The retained YAML 1.1 resolvers (see
    ``_install_scalar_resolvers``) would otherwise turn a service named
    ``yes``/``on``/``123``/``null`` into ``True``/``int``/``None`` — which gets
    no line-map entry (line 218's ``isinstance(key, str)`` guard) and later
    crashes the formatters on the non-string ``Finding.service``. Using the
    source text matches Docker and keeps keys hashable strings.
    """
    key = loader.construct_object(key_node)
    if not isinstance(key, str) and isinstance(key_node, yaml.ScalarNode):
        return key_node.value
    return key


def _reject_duplicate_keys(loader: LineLoader, node: yaml.MappingNode) -> None:
    """Raise if a mapping declares the same key twice (issue #277 P2).

    Docker's loader rejects duplicate mapping keys; PyYAML silently lets the last
    value win, so ``privileged: true`` followed by ``privileged: false`` parsed
    clean and the line map pointed at the wrong occurrence. Matching Docker, this
    is a hard error.

    Runs *before* ``flatten_mapping`` so a merge key (``<<``) that legitimately
    reintroduces an overridden key is not mistaken for a duplicate — merge
    overrides only appear in ``node.value`` after flattening, and they are
    resolved by precedence, not rejected. Unhashable (complex ``? ...``) keys are
    skipped here; the construction loop surfaces them as their own error.
    """
    seen: set[Any] = set()
    for key_node, _value_node in node.value:
        if key_node.tag == _MERGE_TAG:
            continue  # the `<<` merge directive, not a data key
        key = _mapping_key(loader, key_node)
        try:
            duplicate = key in seen
        except TypeError:
            continue  # unhashable key — the construction loop reports it
        if duplicate:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"found duplicate key {key!r}; Docker rejects duplicate mapping keys",
                key_node.start_mark,
            )
        seen.add(key)


_MERGE_TAG = "tag:yaml.org,2002:merge"
_RESET_TAG = "!reset"
_OVERRIDE_TAG = "!override"


def _construct_mapping(loader: LineLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    _reject_duplicate_keys(loader, node)
    merge_keys = sum(1 for key_node, _ in node.value if key_node.tag == _MERGE_TAG)
    written = len(node.value) - merge_keys
    loader.flatten_mapping(node)
    if merge_keys:
        # Counted before the dict below is built: the pairs are still node
        # references here, and the gigabyte is the dict and line-map entry each
        # copied pair becomes.
        loader._merged_pairs += len(node.value) - written
        if loader._merged_pairs > MAX_MERGED_PAIRS:
            raise ComposeError(
                "Not linted: this document's '<<:' merge keys copy more than "
                f"{MAX_MERGED_PAIRS} key/value pairs into the mappings that use "
                "them, so it was not built or graded. The limit is far above "
                "any real Compose file."
            )
    mapping: dict[Any, Any] = {}
    line_map: dict[str, int] = {}
    for key_node, value_node in node.value:
        key = _mapping_key(loader, key_node)
        try:
            hash(key)
        except TypeError as e:
            # YAML's `? <complex>` syntax permits mappings and sequences as
            # keys. Compose files never use these, and letting an unhashable
            # key reach `mapping[key] = value` would raise a raw TypeError
            # that bypasses load_compose's ComposeError wrapping. Surface it
            # as a ConstructorError (subclass of YAMLError) so the public API
            # reports it the same way as any other malformed input.
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"found unhashable key of type {type(key).__name__!s}; "
                "Compose files may only use scalar keys",
                key_node.start_mark,
            ) from e
        if value_node.tag == _OVERRIDE_TAG and isinstance(key, str):
            loader._overrides.setdefault(id(mapping), set()).add(key)
        if value_node.tag == _RESET_TAG:
            if isinstance(key, str):
                loader._resets.setdefault(id(mapping), set()).add(key)
            # `!reset` deletes the key. Verified with `docker compose config`:
            # a file carrying `read_only: !reset true`, `cap_drop: !reset [ALL]`
            # and `security_opt: !reset [...]` deploys a service with *none* of
            # them. Constructing the value as if the tag were absent credited
            # the service with hardening Docker removes, so the absence rules
            # (CL-0003/0006/0007) stayed silent on an unhardened container.
            # Dropping the key models the deletion, which is what every rule
            # already knows how to grade.
            continue
        value = loader.construct_object(value_node)
        if isinstance(key, str):
            line_map[key] = key_node.start_mark.line + 1
        mapping[key] = value
    mapping[_LINES] = line_map
    return mapping


def _construct_sequence(loader: LineLoader, node: yaml.SequenceNode) -> list[Any]:
    items: list[Any] = [loader.construct_object(item_node) for item_node in node.value]
    loader._seq_lines[id(items)] = {
        i: item_node.start_mark.line + 1 for i, item_node in enumerate(node.value)
    }
    return items


def _construct_override_tag(loader: LineLoader, node: yaml.Node) -> Any:
    """Construct a node carrying a Compose override tag (``!reset``/``!override``).

    These are first-class Compose override-file syntax, not arbitrary YAML object
    tags: ``!override`` replaces a value instead of merging it, and ``!reset``
    drops an inherited value. A ``SafeLoader`` has no constructor for them, so it
    raises ``ConstructorError`` and a valid override file is reported broken
    (issue #277 B1).

    ``!override`` is constructed as if the tag were absent, which is correct for
    a single file: the directive changes how the value *merges*, not what it is.
    Verified with `docker compose config` — ``privileged: !override true``
    deploys ``privileged: true``.

    ``!reset`` in the value position of a mapping key never reaches here:
    :func:`_construct_mapping` drops the key outright, because the directive
    deletes it. This constructor still handles the tag in any other position so
    the document parses rather than erroring.

    Delegates to the line-capturing map/seq constructors so line tracking still
    works inside an overridden block, and re-resolves a scalar's implicit type
    so ``!override 8080`` stays an int.
    """
    if isinstance(node, yaml.MappingNode):
        return _construct_mapping(loader, node)
    if isinstance(node, yaml.SequenceNode):
        return _construct_sequence(loader, node)
    # Only a scalar node remains. Re-resolve its implicit type as if the tag were
    # absent so `!override 8080` stays an int and `!reset null` stays None —
    # but *only* for a plain scalar. Quoting is what makes a scalar a string in
    # YAML, and resolving through it turned `!override "0"` into the int 0, a
    # value Compose refuses outright for `user:`; `!override "yes"` into the
    # boolean the quotes were written to prevent; and `!override "8080"` into
    # an int. Untagged values were never affected — the tag was the only route
    # that discarded the style.
    assert isinstance(node, yaml.ScalarNode)  # noqa: S101
    if node.style is not None:
        return loader.construct_yaml_str(node)
    resolved_tag = loader.resolve(yaml.ScalarNode, node.value, (True, False))  # type: ignore[no-untyped-call]
    plain = yaml.ScalarNode(
        resolved_tag, node.value, node.start_mark, node.end_mark, node.style
    )
    return loader.construct_object(plain)


LineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)
LineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_SEQUENCE_TAG,
    _construct_sequence,
)
# Compose override-file tags. `!override` keeps its value; `!reset` deletes the
# key it is attached to (see `_construct_mapping`).
LineLoader.add_constructor("!reset", _construct_override_tag)
LineLoader.add_constructor("!override", _construct_override_tag)
guard_scalar_constructors(LineLoader)


def _install_scalar_resolvers() -> None:
    """Rebuild LineLoader's implicit scalar resolvers without two YAML 1.1 traps.

    PyYAML's ``SafeLoader`` resolves plain scalars with YAML 1.1 rules, which
    mis-type two kinds of Compose value in security-relevant ways:

    * **Sexagesimal integers/floats.** ``22:22`` (and any ``H:C`` port whose
      sides are both <= 59) parses as the base-60 integer ``1342``, so CL-0005's
      ``str(port)`` finds no ``:`` and the published port escapes detection
      (issue #277 F1). The same alternative turns ``5:5``/``25:25``/``53:53``
      into integers.
    * **Timestamps.** A bare ``2024-01-01`` becomes a ``datetime.date``, which is
      not JSON-serializable (latent crash in the JSON/SARIF formatters) and
      breaks string-oriented rules.

    This rebuilds the resolver table from PyYAML's own patterns with the
    sexagesimal ``int``/``float`` alternatives removed and the ``timestamp``
    resolver dropped, leaving every other resolver byte-identical. Booleans keep
    their YAML 1.1 spelling (``yes``/``no``/``on``/``off`` as well as
    ``true``/``false``) deliberately: Docker's loader coerces those words to
    booleans for boolean-typed fields — ``docker compose config`` renders
    ``privileged: yes`` as ``privileged: true`` — so dropping them would make
    CL-0002/CL-0007 miss a hardening bypass Docker honors. Only ``LineLoader`` is
    re-tabled; the global ``yaml.SafeLoader`` is untouched.
    """
    LineLoader.yaml_implicit_resolvers = {}
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(
            r"""^(?:yes|Yes|YES|no|No|NO
                |true|True|TRUE|false|False|FALSE
                |on|On|ON|off|Off|OFF)$""",
            re.X,
        ),
        list("yYnNtTfFoO"),
    )
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:float",
        re.compile(
            r"""^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?
                |\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?
                |[-+]?\.(?:inf|Inf|INF)
                |\.(?:nan|NaN|NAN))$""",
            re.X,
        ),
        list("-+0123456789."),
    )
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:int",
        re.compile(
            r"""^(?:[-+]?0b[0-1_]+
                |[-+]?0[0-7_]+
                |[-+]?(?:0|[1-9][0-9_]*)
                |[-+]?0x[0-9a-fA-F_]+)$""",
            re.X,
        ),
        list("-+0123456789"),
    )
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:merge",
        re.compile(r"^(?:<<)$"),
        ["<"],
    )
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:null",
        re.compile(
            r"""^(?: ~
                |null|Null|NULL
                | )$""",
            re.X,
        ),
        ["~", "n", "N", ""],
    )
    LineLoader.add_implicit_resolver(
        "tag:yaml.org,2002:value",
        re.compile(r"^(?:=)$"),
        ["="],
    )


_install_scalar_resolvers()


class _RepeatBudget:
    """How many repeated line or tag records one load may still write.

    A repeat is a record for a node already recorded under another path, or an
    inherited line copied under an ``extends:`` child. See
    :data:`~compose_lint._limits.MAX_REPEATED_LINES`.
    """

    def __init__(self, limit: int = MAX_REPEATED_LINES) -> None:
        self.remaining = limit

    def take(self, count: int) -> bool:
        """Spend ``count`` if that much is left; say whether it was."""
        if count > self.remaining:
            self.remaining = 0
            return False
        self.remaining -= count
        return True


def _strip_lines(data: Any) -> Any:
    """Remove line-map metadata (the ``_LINES`` sentinel key) at every depth.

    Iterative post-order traversal with an explicit work stack so
    pathologically-nested YAML can't exhaust the interpreter's recursion
    limit. The memo table keyed by object id() also collapses YAML
    anchor-shared subtrees into O(n) work instead of O(2^n).
    """
    if not isinstance(data, (dict, list)):
        return data

    _BUILD = object()
    memo: dict[int, Any] = {}
    stack: list[tuple[Any, ...]] = [(data,)]

    while stack:
        top = stack[-1]
        node = top[0]
        if len(top) == 1:
            if id(node) in memo:
                stack.pop()
                continue
            stack[-1] = (node, _BUILD)
            if isinstance(node, dict):
                for v in node.values():
                    if isinstance(v, (dict, list)) and id(v) not in memo:
                        stack.append((v,))
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)) and id(item) not in memo:
                        stack.append((item,))
        else:
            stack.pop()
            if isinstance(node, dict):
                memo[id(node)] = {
                    k: memo[id(v)] if isinstance(v, (dict, list)) else v
                    for k, v in node.items()
                    if k is not _LINES
                }
            else:
                memo[id(node)] = [
                    memo[id(item)] if isinstance(item, (dict, list)) else item
                    for item in node
                ]

    return memo[id(data)]


def _collect_lines(
    data: Any,
    seq_lines: dict[int, dict[int, int]] | None = None,
    prefix: str = "",
    repeats: _RepeatBudget | None = None,
) -> dict[str, int]:
    """Collect line numbers into a flat dot-notation map.

    Iterative traversal with an explicit work stack so pathologically-
    nested YAML can't exhaust the interpreter's recursion limit.

    A container's own direct keys/items are recorded under *every* path that
    reaches it, but its children are pushed (its subtree walked) only the first
    time it is reached. This is the fix for issue #279 E3: when a service both
    defines an anchor and is aliased elsewhere, the alias and the
    anchor-definer reach the same shared dict, and the previous "skip the whole
    container on revisit" logic recorded the shared keys under only one of the
    two paths — so the other service's findings reported ``line=None`` (often
    the anchor-definer's, the most obvious location to a reader).

    Recording-per-path stays linear, not O(branching^depth): children are
    pushed once per unique container, so the number of (container, path) pops is
    bounded by the edge count of the unique-node DAG, not the number of
    root-to-node paths. The ``expanded`` set keyed by id() preserves the
    chained-alias DoS guard from issue #154. A shared subtree's *deeper* lines
    are still recorded under only its first-reached path; rule lookups are
    shallow (``services.<svc>.<key>``, with a list index falling back to the
    list's own line), so the direct-key recording covers them.

    Recording under every path is still one record per path, and the paths to
    one node multiply: a mapping aliased into every service is its size times
    the services. ``repeats`` bounds those records; once it is spent, a
    container reached again is not recorded again, and its keys have a line
    only under the path that reached it first.
    """
    seq_lines = seq_lines or {}
    repeats = repeats if repeats is not None else _RepeatBudget()
    lines: dict[str, int] = {}
    expanded: set[int] = set()
    # Paths that two different nodes both claim. Joining path segments with "."
    # is lossy when a segment contains one: a service named `web.logging` and
    # service `web`'s `logging:` child both spell `services.web.logging`, and
    # last-write-wins handed one of them the other's line. A fixer then checked
    # its anchor/merge-key refusal against a different service's line, and an
    # edit every fixer is required to refuse was applied. Rather than return a
    # line belonging to somewhere else, drop the key: `lines.get` yields None,
    # which every consumer already treats as "cannot locate this — refuse".
    ambiguous: set[str] = set()

    # What the map's keys cost in characters. Each key spells its whole path,
    # so a service name thousands of characters long is repeated in every key
    # under it: one 8,000-character name over 60,000 labels was a 1 MB file and
    # a 600 MB line map. Past the budget a key is not recorded.
    key_chars = [MAX_LINE_KEY_CHARS]

    def record(full_key: str, line: int) -> None:
        if len(full_key) > key_chars[0]:
            key_chars[0] = 0
            return
        key_chars[0] -= len(full_key)
        previous = lines.get(full_key)
        # The same node reached by two paths yields two different keys, so a
        # repeat with a *different* line is always a genuine collision.
        if previous is not None and previous != line:
            ambiguous.add(full_key)
        else:
            lines[full_key] = line

    stack: list[tuple[Any, str]] = [(data, prefix)]
    while stack:
        current, current_prefix = stack.pop()
        if isinstance(current, dict):
            first = id(current) not in expanded
            if first:
                expanded.add(id(current))
            elif not repeats.take(len(current)):
                continue
            line_map = current.get(_LINES, {})
            for key, value in current.items():
                if key is _LINES:
                    continue
                full_key = f"{current_prefix}.{key}" if current_prefix else key
                if key in line_map:
                    record(full_key, line_map[key])
                # A scalar has nothing below it to record; queueing it held
                # every leaf's full path in memory at once.
                if first and isinstance(value, (dict, list)):
                    stack.append((value, full_key))
        elif isinstance(current, list):
            first = id(current) not in expanded
            if first:
                expanded.add(id(current))
            elif not repeats.take(len(current)):
                continue
            item_lines = seq_lines.get(id(current), {})
            for i, item in enumerate(current):
                full_key = f"{current_prefix}[{i}]"
                if i in item_lines:
                    record(full_key, item_lines[i])
                if first and isinstance(item, (dict, list)):
                    stack.append((item, full_key))
    for key in ambiguous:
        lines.pop(key, None)
    return lines


def _collect_tagged(
    data: Any,
    tagged: dict[int, set[str]],
    prefix: str = "",
    repeats: _RepeatBudget | None = None,
    dropped: list[str] | None = None,
) -> frozenset[str]:
    """Collect dot-notation paths of keys carrying a Compose merge directive.

    Walks the *raw* document (before :func:`_strip_lines` rebuilds it, which
    would invalidate the id() keys) with the same iterative work-stack shape as
    :func:`_collect_lines`, and spends the same ``repeats`` budget on a tagged
    mapping reached by a second path.

    Unlike a line, a directive changes what the merge builds: a ``!reset``
    left uncollected keeps hardening Compose deletes. So each path whose
    directives the budget refused is appended to ``dropped``, for the caller
    to report as a coverage gap.
    """
    if not tagged:
        return frozenset()
    repeats = repeats if repeats is not None else _RepeatBudget()
    found: set[str] = set()
    expanded: set[int] = set()
    stack: list[tuple[Any, str]] = [(data, prefix)]
    while stack:
        current, current_prefix = stack.pop()
        if isinstance(current, dict):
            keys = tagged.get(id(current), ())
            if id(current) not in expanded or repeats.take(len(keys)):
                for key in keys:
                    found.add(f"{current_prefix}.{key}" if current_prefix else key)
            elif keys and dropped is not None:
                dropped.append(current_prefix)
            if id(current) in expanded:
                continue
            expanded.add(id(current))
            for key, value in current.items():
                if key is _LINES:
                    continue
                stack.append(
                    (value, f"{current_prefix}.{key}" if current_prefix else key)
                )
        elif isinstance(current, list):
            if id(current) in expanded:
                continue
            expanded.add(id(current))
            for i, item in enumerate(current):
                stack.append((item, f"{current_prefix}[{i}]"))
    return frozenset(found)


def _validate_compose(
    data: Any, *, merging: bool = False, include_resolvable: bool = False
) -> dict[str, Any]:
    """Validate that parsed YAML is a Docker Compose file.

    ``merging`` relaxes the per-service check for a document that is one
    half of a merge, where a service may legitimately carry no body, and
    admits a structural fragment as an overlay half: Compose merges such a
    document as-is and deploys the base unaltered, so refusing it there
    discarded a lintable project and reported PASS on one that was never
    graded (#671). Linted on its own the fragment still raises.

    ``include_resolvable`` defers the include-only refusal rather than
    retiring it. An include-only file has no services of its own, and #516's
    rule stands: reporting one clean without reading what it pulls in is a
    false pass. What changed in ADR-036 is *when* the question can be
    answered — the caller is about to follow those references, so the check
    moves to after the merge, where "no services" means the references really
    could not be followed rather than that they were never tried.
    """
    if not isinstance(data, dict):
        raise ComposeError(
            "Not a valid Compose file: expected a YAML mapping at the top level"
        )

    if "jobs" in data:
        _validate_bodies(data["jobs"], "jobs", "job", merging=merging)
    if "services" not in data:
        if include_resolvable and "include" in data:
            return data
        if "jobs" in data:
            # A file of jobs alone is valid Compose (`docker compose run <job>`
            # runs one; measured on Compose 5.6.1), and every job is a graded
            # unit (ADR-040 §5).
            return data
        classified = _classify_missing_services(data)
        if merging and isinstance(classified, ComposeFragmentError):
            # Fragment overlay half: contribute its top-level keys to the
            # merge. v1-shaped and own-config documents still raise —
            # Compose refuses those projects outright (#673).
            return data
        raise classified

    _validate_bodies(data["services"], "services", "service", merging=merging)
    return data


def _validate_bodies(block: Any, key: str, noun: str, *, merging: bool) -> None:
    """Refuse a ``services:`` or ``jobs:`` block that is not a mapping of mappings."""
    if not isinstance(block, dict):
        raise ComposeError(f"Not a valid Compose file: '{key}' must be a mapping")

    for name, config in block.items():
        if name is _LINES:
            continue
        if config is None and merging:
            # `web:` with no body is a legal overlay half — verified against
            # `docker compose config`, which merges it as "no changes to web"
            # and deploys the base unaltered. Refusing it failed the *pair*,
            # so a valid stack did not lint at all. Standalone files keep the
            # stricter rule: a service with no body cannot run on its own.
            continue
        if not isinstance(config, dict):
            raise ComposeError(
                f"Not a valid Compose file: {noun} '{name}' must be a mapping"
            )


def _lines_by_service(
    lines: Mapping[str, int],
    services: Mapping[Any, Any],
    wanted: Iterable[str],
    section: str = "services",
) -> dict[str, dict[str, int]]:
    """Each ``wanted`` service's own entries of the line map.

    A service name can contain `.` or `[`, so a path belongs to the shortest
    declared name that is a prefix of it at a separator. That is a property of
    the name alone: a path under ``a.b`` belongs to ``a`` whenever ``a`` is also
    declared, and otherwise to ``a.b``. So each wanted name is checked once,
    and its paths are the contiguous run of sorted keys under its prefix.

    It used to cut every path at every separator and look up each prefix, which
    is quadratic in the dots of a name: one service with a 4,000-dot name and
    1,000 labels took seconds, on every document, whether or not anything used
    ``extends:``. Only the services an in-file ``extends:`` relates are asked
    for now.
    """
    names = {name for name in services if isinstance(name, str)}
    lengths = {len(name) for name in names}
    keys = sorted(path for path in lines if path.startswith(f"{section}."))
    grouped: dict[str, dict[str, int]] = {}
    for name in wanted:
        if name not in names or _shadowed(name, names, lengths):
            continue
        own: dict[str, int] = {}
        base = f"{section}.{name}"
        if base in lines:
            own[base] = lines[base]
        for start in (f"{base}.", f"{base}["):
            i = bisect_left(keys, start)
            while i < len(keys) and keys[i].startswith(start):
                own[keys[i]] = lines[keys[i]]
                i += 1
        grouped[name] = own
    return grouped


def _shadowed(name: str, names: set[str], lengths: set[int]) -> bool:
    """Whether a shorter declared name is a prefix of ``name`` at a separator.

    Only positions whose length some declared name has are sliced, so the cost
    is bounded by the separators in ``name`` and not by their square.
    """
    for match in _SEPARATOR.finditer(name):
        cut = match.start()
        if cut in lengths and name[:cut] in names:
            return True
    return False


_SEPARATOR = re.compile(r"[.\[]")


def _merged_service_lines(
    child_path: str, own: Mapping[str, int], recorded: Mapping[str, int]
) -> dict[str, int]:
    """The child's lines after the merge: recorded, except its own plain keys.

    The recorder seeds a key both services write with the base's line, which is
    right for an overlay (the base is the file being fixed) and wrong here: the
    child's ``cap_add:`` is on the child's line. A path through a sequence
    index keeps the recorded line, because the index itself moved.

    For the same reason, the child's own line for an index is dropped when the
    merge re-recorded that sequence without it. A second child merging the same
    aliased list onto the same base hits the merge memo, which records the
    sequence's key and nothing below it; the child's ``cap_add[0]`` would then
    keep the line of its own first item while index 0 now holds the base's.
    With no line for the index, a finding falls back to the sequence's key,
    which is less precise but names the right place.
    """
    merged = dict(own)
    merged.update(recorded)
    for path, line in own.items():
        rest = path[len(child_path) :]
        if "[" not in rest:
            merged[path] = line
            continue
        sequence = child_path + rest[: rest.index("[")]
        if path not in recorded and sequence in recorded:
            del merged[path]
    return merged


def _in_file_target(cfg: Any) -> str | None:
    """The service an in-file ``extends:`` names, or ``None``."""
    if not isinstance(cfg, dict):
        return None
    ext = cfg.get("extends")
    if isinstance(ext, str):
        return ext
    if isinstance(ext, dict) and "file" not in ext:
        service = ext.get("service")
        if isinstance(service, str):
            return service
    return None


def _resolve_in_file_extends(
    data: dict[str, Any],
    lines: dict[str, int] | None = None,
    *,
    resets: frozenset[str] = frozenset(),
    overrides: frozenset[str] = frozenset(),
    skip: frozenset[str] = frozenset(),
    repeats: _RepeatBudget | None = None,
    section: str = "services",
) -> list[str]:
    """Merge in-file ``extends`` targets into each service, in place.

    A service can inherit another's config via ``extends``. This resolves the
    *in-file* forms — ``extends: <name>`` and ``extends: {service: <name>}`` —
    by merging the recursively-resolved target into the child. Without this, a
    child inheriting hardening is flagged for missing it and one inheriting a
    dangerous key is not flagged at all (issue #517). Cross-file
    ``extends: {file: ...}`` is :func:`_resolve_cross_file_extends`'s.

    The merge is the one overlays use, so it honours the child's ``!reset`` and
    ``!override`` (``resets``/``overrides``, this document's tagged paths) as
    Compose does: ``cap_drop: !reset []`` removes the inherited hardening, and
    ``cap_add: !override [CHOWN]`` replaces the base's grant instead of adding
    to it.

    ``skip`` names services that arrived already resolved — from an included
    document, which resolved its own ``extends:`` against its own directory.
    They are still usable as a base; they are not merged again.

    Returns one coverage-gap message per target that cannot be followed.
    Compose refuses a missing target and a cycle outright, per file (measured
    on Compose 5.5.0: an overlay cannot extend a service another ``-f`` file
    declares), so neither is a quiet pass here.

    The child's ``extends`` key is intentionally *kept* after merging: the
    fixers refuse to edit either side of an ``extends`` relationship (a text
    edit could create a post-merge duplicate Docker rejects), and that refusal
    keys on the ``extends`` marker still being present.

    ``lines``, when given, is updated in place so an inherited item names the
    line that wrote it (#881). An append merge moves every index — the child's
    ``cap_add[0]`` is the base's first entry once merged — and an inherited key
    the child never wrote had no line at all. A child's own mapping keys keep
    the child's lines, since that is where an edit to them belongs; the fix
    engine refuses any edit outside the finding's own service block, so a
    child's inherited finding is never fixed by editing the base.

    Every child records its base's lines again under its own name, which is
    the base's size times the children: ``repeats`` bounds it. A child past
    the budget keeps its own lines, and what it inherits has none.

    ``section`` is ``"jobs"`` for the job pass. A job's in-file ``extends:``
    names another *job*, never a service (Compose 5.8.0: "job 'web' not
    found" for a job extending a service), and merges exactly as a service's
    does, chains, cycle refusal, ``!reset`` and ``!override`` included.
    """
    services = data.get(section)
    if not isinstance(services, dict):
        return []
    noun = "job" if section == "jobs" else "service"
    repeats = repeats if repeats is not None else _RepeatBudget()
    related = {
        name
        for child, cfg in services.items()
        if (target := _in_file_target(cfg)) is not None
        for name in (child, target)
    }
    if not related:
        return []
    by_service = (
        _lines_by_service(lines, services, related, section)
        if lines is not None
        else {}
    )
    resolved_lines: dict[str, dict[str, int]] = {}
    resolved: dict[str, Any] = {}
    # Two services that are one aliased mapping merge once. YAML aliases make
    # the document a DAG, and re-merging a shared subtree per path was
    # exponential (tests/test_resource_bounds.py).
    memo: dict[tuple[int, int], tuple[Any, dict[str, int]]] = {}
    # Shared by every merge below, for subtrees reached by more than one path.
    subtree_memo: dict[tuple[int, int, str], Any] = {}
    refused: dict[tuple[str, str], list[str]] = {}

    def _lines_of(name: str) -> dict[str, int]:
        return resolved_lines.get(name, by_service.get(name, {}))

    def _resolve(name: str, stack: tuple[str, ...]) -> Any:
        if name in resolved:
            return resolved[name]
        cfg = services[name]
        if not isinstance(cfg, dict) or name in skip:
            resolved[name] = cfg
            return cfg
        target = _in_file_target(cfg)
        if target is None:
            resolved[name] = cfg
            return cfg
        if target not in services:
            refused.setdefault(
                (target, f"this file declares no {noun} '{target}'"), []
            ).append(name)
            resolved[name] = cfg
            return cfg
        if target == name or target in stack:
            refused.setdefault(
                (target, f"the chain returns to a {noun} it already inherited"), []
            ).append(name)
            resolved[name] = cfg
            return cfg
        if not isinstance(services[target], dict):
            resolved[name] = cfg
            return cfg
        parent = _resolve(target, (*stack, name))
        child_path = f"{section}.{name}"
        key = (id(parent), id(cfg))
        cached = memo.get(key)
        if cached is not None and not repeats.take(len(cached[1])):
            cached = (cached[0], {})
        if cached is None:
            base_lines = _lines_of(target)
            if not repeats.take(len(base_lines)):
                base_lines = {}
            merged, recorded = merge_extended(
                parent,
                cfg,
                child_path=child_path,
                base_path=f"{section}.{target}",
                base_lines=base_lines,
                child_lines=by_service.get(name, {}),
                resets=resets,
                overrides=overrides,
                memo=subtree_memo,
            )
            # Relative to the child, so another child that is the same aliased
            # mapping extending the same base reuses them under its own name.
            memo[key] = (
                merged,
                {path[len(child_path) :]: line for path, line in recorded.items()},
            )
        else:
            merged, relative = cached
            recorded = {child_path + rest: line for rest, line in relative.items()}
        if lines is not None:
            resolved_lines[name] = _merged_service_lines(
                child_path, by_service.get(name, {}), recorded
            )
        resolved[name] = merged
        return merged

    for name in list(services):
        services[name] = _resolve(name, ())
    if lines is not None:
        for name, service_lines in resolved_lines.items():
            # A child's own line `_merged_service_lines` dropped is stale, and
            # an update alone would leave it in the map.
            for stale in by_service.get(name, {}).keys() - service_lines.keys():
                lines.pop(stale, None)
            lines.update(service_lines)

    # Both reasons recorded above, a missing target and a cycle, are ones
    # Compose refuses outright.
    gaps: list[str] = []
    for (target, reason), children in refused.items():
        listed = ", ".join(repr(child) for child in sorted(set(children)))
        gaps.append(
            ComposeRefusesGap(
                f"'extends: {target}' was not merged because {reason}, so "
                f"{listed} {'was' if len(set(children)) == 1 else 'were'} "
                "graded without the inherited base."
            )
        )
    return gaps


# Compose follows `extends:` chains as deep as an author writes them, and since
# ADR-036 so does compose-lint — which turns one document into an entry point
# for reads of others, so the expansion is bounded in both directions: how deep
# one chain goes, and how many files one run of a single document may open.
#
# The numbers are deliberately far above anything a hand-written stack reaches
# and are not derived from measurement: the corpus stores files with no sibling
# context, so it can report how many references a document makes but not how
# deep a chain actually resolves. They exist so that a cycle the guard below
# somehow misses, or a fan-out written to be pathological, ends as a coverage
# gap rather than as an outage — the same role as the caps in `_limits`.
MAX_REFERENCE_DEPTH = 8
MAX_REFERENCE_FILES = 64


class _ExtendsBudget:
    """How many files one document's cross-file expansion may still open.

    Shared by every reference reached from one primary document, so a wide
    fan-out cannot spend a fresh allowance per branch. Depth is carried
    separately, down the call stack, because it is a property of one chain
    rather than of the document.
    """

    def __init__(self) -> None:
        self.files = 0

    def spend_file(self) -> bool:
        self.files += 1
        return self.files <= MAX_REFERENCE_FILES


def _unwanted_services(
    data: dict[str, Any], wanted: str, section: str = "services"
) -> frozenset[str]:
    """Units of a base document's ``section`` that ``wanted`` does not inherit.

    ``wanted`` and the chain of in-file bases it extends are kept; everything
    else is left as written by both ``extends:`` passes.
    """
    services = data.get(section)
    if not isinstance(services, dict):
        return frozenset()
    keep: set[str] = set()
    name: Any = wanted
    while isinstance(name, str) and name in services and name not in keep:
        keep.add(name)
        name = _in_file_target(services[name])
    return frozenset(n for n in services if n is not _LINES and n not in keep)


def _all_units(data: dict[str, Any], section: str) -> frozenset[str]:
    """Every unit name in a document's ``section``, for a pass to leave alone."""
    units = data.get(section)
    if not isinstance(units, dict):
        return frozenset()
    return frozenset(n for n in units if n is not _LINES)


def _extends_file_ref(config: Any) -> tuple[str, Any] | None:
    """The ``(file, service)`` of a cross-file ``extends:``, or ``None``.

    Only the mapping form carries a ``file:``; the string short form and
    ``{service: ...}`` name a service in this document and are resolved by
    :func:`_resolve_in_file_extends`.
    """
    if not isinstance(config, dict):
        return None
    ext = config.get("extends")
    if not isinstance(ext, dict):
        return None
    target = ext.get("file")
    if not isinstance(target, str) or not target:
        return None
    return target, ext.get("service")


def _locate_reference(
    reference: str, project_dir: Path, prefix: tuple[str, ...]
) -> tuple[Path | None, str]:
    """Resolve a document reference under ``project_dir``, or say why not.

    ``project_dir`` is the containment root (ADR-038: the repository that holds
    the project, or the project directory when there is none), and ``prefix``
    is the directory of the document that *wrote* the reference, spelled
    relative to that root. The prefix is what makes the two questions
    separable. A reference is written relative to its own file; containment is
    measured against the root. Seeding the segment walk with the prefix
    answers both in one pass: ``../other/base2.yml`` written in
    ``shared/base.yml`` cleans to ``other/base2.yml`` and stays inside, while
    the same spelling in a file at the root pops past the start and leaves.

    Both halves matter, and getting either wrong is silent. Resolving against
    the project root instead of the writing file's directory reported a
    ``../`` climb from a subdirectory as leaving the project — a false coverage
    gap over a base Compose merges — and pointed ``./decoy.yml`` at the root's
    copy rather than the sibling's, which is not a gap at all but a *different
    file read as if it were the right one*. Both are verified against Compose
    5.5.0 in ``tests/test_cross_file_extends.py``.

    The lexical half of the two-gate containment rule ADR-036 carries over from
    ``env_file:``: whether a path *says* it leaves the project is a fact about
    the document, identical on every platform (ADR-023 §1), so it is answered
    before anything touches the filesystem. The physical half — a committed
    symlink that passes lexically and points out — is
    :func:`~compose_lint._safe_read.read_text_bounded`'s ``within`` gate, at
    the moment of reading.

    An unresolved interpolation is refused ahead of both. ``${BASE}/base.yml``
    has no shipped value, so there is no path to grade: guessing one would
    either invent a finding or, worse, read whatever file the guess landed on.

    ``tests/test_oracle_harness.py`` re-derives the reachable half of this from
    the binary on every run; the containment half is policy and is registered
    as a divergence (``tests/oracle_harness/_divergences.py``), because Compose
    reads a reference this refuses.
    """
    if "${" in reference:
        return None, "its path is interpolated and has no shipped value"
    segments = project_relative(reference, prefix)
    if segments is None:
        return None, "it resolves outside the repository"
    return project_dir.joinpath(*segments), ""


def _rebase_env_files(
    data: dict[str, Any], prefix: tuple[str, ...], project: tuple[str, ...]
) -> None:
    """Re-express a document's own ``env_file:`` paths against the project.

    Bind sources are made absolute during the base's own parse, so the merge
    carries them across correctly. ``env_file:`` is resolved later and
    elsewhere — :func:`~compose_lint._service_env.resolve_env_files` is handed
    the *primary* file's directory — so an inherited ``./app.env`` would be
    read from beside the extending file rather than from beside the base, which
    is not where Compose reads it and could open a different file that happens
    to exist there.

    Both ``prefix`` (the writing document's directory) and ``project`` (the
    primary file's) are spelled as segments under the containment root, and
    the result is spelled relative to ``project``, because that is the frame
    the merged document is read in — by :func:`resolve_env_files`, and by
    Compose when the oracle harness hands it the merge. A base at ``shared/``
    writing ``./app.env`` for a project at ``svc/`` yields ``../shared/app.env``,
    which is what the primary would have to write to read the same file.

    Rewriting the spelling rather than resolving it keeps the whole path
    lexical and deploy-host-independent (ADR-023 §1): ``../app.env`` written in
    ``shared/base.yml`` becomes ``app.env``, and one that pops past the root
    is left exactly as written so it grades as leaving, which is what it does.
    """

    def _rebased(value: Any) -> Any:
        if isinstance(value, str):
            segments = project_relative(value, prefix)
            if not segments:
                return value
            shared = 0
            for ours, theirs in zip(project, segments, strict=False):
                if ours != theirs:
                    break
                shared += 1
            climb = [".."] * (len(project) - shared)
            return "/".join([*climb, *segments[shared:]])
        if isinstance(value, list):
            return [_rebased(item) for item in value]
        if isinstance(value, dict) and "path" in value:
            return {**value, "path": _rebased(value["path"])}
        return value

    for _name, config in container_specs(data):
        if "env_file" in config:
            config["env_file"] = _rebased(config["env_file"])


@dataclass(frozen=True)
class _IncludeEntry:
    """One ``include:`` entry: a sub-project, and where its paths resolve.

    An entry is a *project*, not a file list. Every relative path written
    anywhere inside it — a bind source, a nested ``include:``, an ``env_file:``
    target — resolves against that one directory, which is ``project_directory:``
    if the entry gives one and otherwise the directory of the **first** path.
    Measured against Compose 5.5.0 on an entry listing ``parts/a.yaml`` then
    ``sub/compose.yaml``: ``./local`` written in ``sub/compose.yaml`` mounts
    ``parts/local``, its ``include: ./nested.yaml`` reads ``parts/nested.yaml``,
    and its ``env_file: ./local.vars`` reads ``parts/local.vars``. Swapping the
    two paths moves all three to ``sub/``.

    Its own ``.env`` moves with it: with ``TAG`` defined in both ``parts/.env``
    and ``sub/.env``, ``nginx:${TAG:-fallback}`` in ``sub/compose.yaml`` ships
    ``nginx:from-parts``, and under ``project_directory: .`` — a root with no
    ``.env`` — it ships the default. It still sits *under* the including
    project's ``.env``, which wins on any name they share.
    """

    references: tuple[str, ...]
    project_directory: str | None = None
    # The entry's `env_file:` paths, or None when it names none and the
    # sub-project's own `.env` is read. See :class:`_EnvFiles`.
    env_files: tuple[str, ...] | None = None
    # An `env_file:` that is neither a path nor a list of paths. Compose
    # refuses the project ("invalid type ... for string list").
    env_file_invalid: bool = False


@dataclass(frozen=True)
class _EnvFiles:
    """An ``include:`` entry's ``env_file:`` list, read in place of its ``.env``.

    One layer of a document's environment, where a plain directory is the layer
    "that directory's ``.env``". Measured on Compose 5.5.0, 5.7.1 and 5.8.0:

    - The listed files **replace** the sub-project's own ``.env``. With
      ``A=own`` in ``sub/.env`` and an entry ``{path: sub/i.yml, env_file:
      m.env}``, ``${A:-d}`` in ``sub/i.yml`` ships ``d`` unless ``m.env`` sets
      it. ``env_file: []`` and a null value name nothing, and the ``.env`` is
      read as usual.
    - Later files win, and a value may reference a name an earlier file set.
    - The including project's environment still wins every name they share,
      and a reference inside a listed file reads that environment ahead of the
      file's own definition (:func:`~compose_lint._env_file.parse_env`).
    - The values reach every document the entry pulls in, nested includes and
      ``extends:`` bases alike, as a directory layer's do.
    - ``/dev/null`` is read as an empty file, so an entry naming only it has no
      env file at all.

    ``texts`` holds what was read, in the entry's order. It is read once, when
    the entry is resolved, so a file that cannot be read is one coverage gap
    and one spend against the file budget however many documents sit under it.
    """

    directory: Path
    texts: tuple[str, ...]


def _entry_env_files(value: Any) -> tuple[tuple[str, ...] | None, bool]:
    """An entry's ``env_file:`` as paths, and whether Compose refuses the value."""
    if value is None:
        return None, False
    if isinstance(value, str):
        # An empty path is refused: Compose resolves it to the project
        # directory and reports "is not a file".
        return ((value,), False) if value else (None, True)
    if isinstance(value, list):
        if not all(isinstance(item, str) and item for item in value):
            return None, True
        return (tuple(value) or None), False
    return None, True


def _include_entries(data: dict[str, Any]) -> list[_IncludeEntry]:
    """The references each ``include:`` entry names, one entry per element.

    Both spellings, because they nest differently and the nesting decides the
    merge order. A bare string is one document. The object form's ``path:``
    takes a string *or a list*, and a list is one project assembled from
    several files — so it folds like ``-f a -f b``, later winning, while the
    entries around it fold the other way (see :func:`_resolve_includes`).
    """
    raw = data.get("include")
    if not isinstance(raw, list):
        return []
    entries: list[_IncludeEntry] = []
    for entry in raw:
        if isinstance(entry, str) and entry:
            entries.append(_IncludeEntry((entry,)))
        elif isinstance(entry, dict):
            path = entry.get("path")
            directory = entry.get("project_directory")
            directory = directory if isinstance(directory, str) and directory else None
            env_files, invalid = _entry_env_files(entry.get("env_file"))
            if isinstance(path, str) and path:
                entries.append(_IncludeEntry((path,), directory, env_files, invalid))
            elif isinstance(path, list):
                found = tuple(item for item in path if isinstance(item, str) and item)
                if found:
                    entries.append(_IncludeEntry(found, directory, env_files, invalid))
    return entries


def _entry_directory(
    entry: _IncludeEntry, project_dir: Path, prefix: tuple[str, ...]
) -> tuple[Path | None, str]:
    """The directory an entry's relative paths resolve against, and why not.

    With no ``project_directory:``, the directory is the first path's, or
    None when that path cannot be located; the reference's own gap reports
    it, and callers fall back to each file's own directory, which is what a
    single-path entry resolves to anyway.

    A ``project_directory:`` that cannot be placed — interpolated, leaving the
    project, or a link out of reach — returns None *with a reason*, and the
    caller reports the whole entry as a coverage gap. Falling back to the
    file's own directory there was silent and wrong: Compose reads that
    entry's ``.env`` and resolves its bind sources from the named directory,
    so the fallback graded values and paths Compose never uses, with exit 0.
    """
    if entry.project_directory is not None:
        if "$" in entry.project_directory:
            return None, "its project_directory: is interpolated"
        # `project_relative` answers about a *file*, so an empty result means
        # the path named nothing and it returns None both for `.` — the project
        # root, which is a perfectly good project directory — and for a path
        # that climbs out of the project. Asking about a file *inside* the
        # directory separates the two, and then the file is dropped again.
        segments = project_relative(f"{entry.project_directory}/x", prefix)
        if segments is None:
            return None, "its project_directory: leaves the repository"
        directory = project_dir.absolute().joinpath(*segments[:-1])
        # The lexical check above answers what the path *says*. A committed
        # directory symlink says nothing, and named here it sent the `.env`
        # read to wherever the link pointed. Asked of this filesystem, under
        # the same link rule as every read (`out_of_reach`).
        if out_of_reach(directory, project_dir):
            return None, f"its project_directory: {OUT_OF_REACH}"
        return directory, ""
    located, _why = _locate_reference(entry.references[0], project_dir, prefix)
    return (None if located is None else located.absolute().parent), ""


# Compose's spelling of "no env file": read as an empty one, on every platform.
_NO_ENV_FILE = "/dev/null"


def _read_entry_env_files(
    entry: _IncludeEntry,
    *,
    project_dir: Path,
    prefix: tuple[str, ...],
    budget: _ExtendsBudget,
) -> tuple[tuple[str, ...] | None, list[str]]:
    """The text of each ``env_file:`` an entry names, and a gap per file unread.

    ``None`` means the entry names none, and its own ``.env`` is read instead.
    A path is relative to the project directory of the document that *wrote*
    the entry, which ``prefix`` spells: measured on Compose 5.8.0 at every
    depth of an include tree, and with a ``project_directory:`` on the entry
    that included the writing document. (Before 5.8.0 a nested entry's path was
    looked up from the working directory of the process, compose-go #996.)

    Every read passes the gates every other reference passes: the lexical one
    in :func:`_locate_reference`, and the link rule and size cap of the bounded
    read. A file that fails one is a coverage gap, and the entry is graded
    with the files that were read, because what this one supplies is unknown.
    Compose refuses a missing file, a directory and a value of the wrong type.
    """
    gaps: list[str] = []
    shown = entry.references[0]

    def _gap(what: str, reason: str, *, compose_refuses: bool = False) -> None:
        message = (
            f"'include: {shown}' names {what}, which was not read because "
            f"{reason}, so the values it supplies to the included files were "
            "not graded."
        )
        gaps.append(ComposeRefusesGap(message) if compose_refuses else message)

    if entry.env_file_invalid:
        _gap(
            "an env_file:",
            "it is not a path or a list of paths",
            compose_refuses=True,
        )
        return (), gaps
    if entry.env_files is None:
        return None, gaps

    texts: list[str] = []
    for reference in entry.env_files:
        if reference == _NO_ENV_FILE:
            continue
        what = f"env_file '{reference}'"
        target, why = _locate_reference(reference, project_dir, prefix)
        if target is None:
            _gap(what, why)
            continue
        # Unusable is not a directory; the read below reports it.
        if is_dir(target, unusable=False):
            _gap(what, "it is a directory", compose_refuses=True)
            continue
        if not budget.spend_file():
            _gap(what, f"the document opens more than {MAX_REFERENCE_FILES} files")
            continue
        try:
            texts.append(
                read_text_bounded(target, max_bytes=MAX_ENV_BYTES, within=project_dir)
            )
        except OutsideProjectError:
            _gap(what, f"it {OUT_OF_REACH}")
        except FileNotFoundError:
            _gap(what, "the file was not found", compose_refuses=True)
        except UnicodeDecodeError as exc:
            _gap(what, f"it is not valid UTF-8 (byte {exc.start})")
        except (UnsafeFileError, OSError) as exc:
            _gap(what, f"it could not be read safely ({exc})")
    return tuple(texts), gaps


def _layered_environment(
    layers: tuple[Path | _EnvFiles, ...],
    wanted: set[str],
    *,
    project_dir: Path | None,
    own: Path,
) -> tuple[dict[str, str], list[str]]:
    """What a document's layers supply for ``wanted``, and a gap per ``.env`` unread.

    ``layers`` runs from the document's own sub-project out to the project the
    run was pointed at, and an outer layer wins every name it shares with an
    inner one. A directory layer is that directory's ``.env``; an
    :class:`_EnvFiles` layer is the files an ``include:`` entry named instead.

    A layer resolves its references against the layers outside it, ahead of
    its own definitions (measured on Compose 5.5.0 and 5.8.0 for an included
    project's ``.env`` as for an entry's files: with ``P=proj`` in the
    project's ``.env``, ``P=own`` then ``K=${P}`` in an included one ships
    ``K=proj``). So the outer layers are read for ``wanted`` grown by what the
    inner ones reference, and the layers are resolved outermost first.
    """
    # Each layer's text, in the layer's own order: one `.env`, or an entry's
    # files. A directory with no readable `.env` contributes nothing.
    gaps: list[str] = []
    texts: list[tuple[str, ...]] = []
    for layer in layers:
        if isinstance(layer, _EnvFiles):
            texts.append(layer.texts)
            continue
        # Inside the project, not merely inside the directory: an included
        # file's `.env` may link to one elsewhere in the same project, but
        # never out of it.
        text = read_env_text(layer, within=project_dir or layer)
        if text is None:
            gap = _unread_env_gap(layer, project_dir, own=own)
            if gap is not None and gap not in gaps:
                gaps.append(gap)
        texts.append(() if text is None else (text,))

    needed = set(wanted)
    for layer_texts in texts:
        for text in reversed(layer_texts):
            needed = env_closure(text, needed)

    environment: dict[str, str] = {}
    for layer_texts in reversed(texts):
        # What this layer has set so far: each file's keys over the earlier
        # files', less any name a later one left unresolved.
        supplied: dict[str, str] = {}
        for text in layer_texts:
            parsed = parse_env(text, needed, environment=environment, earlier=supplied)
            supplied = dict(parsed.values)
        for name, value in supplied.items():
            environment.setdefault(name, value)
    return environment, gaps


def _resolve_includes(  # noqa: PLR0913
    data: dict[str, Any],
    lines: dict[str, int],
    *,
    document_path: Path,
    base_dir: Path,
    project_dir: Path,
    env_dirs: tuple[Path | _EnvFiles, ...],
    use_env: bool,
    budget: _ExtendsBudget,
    repeats: _RepeatBudget | None = None,
    env_seen: dict[str, dict[str, str]] | None = None,
    depth: int,
    chain: tuple[str, ...],
    prefix: tuple[str, ...],
) -> tuple[dict[str, Any], dict[str, int], list[str], dict[str, frozenset[str]]]:
    """Fold every resolvable ``include:`` into this document.

    Returns the merged document, its line map, one message per reference
    that stayed a coverage gap, and, by section (``services``, ``jobs``), the
    names whose ``extends:`` an included document already resolved.

    **The fold runs backwards, and that is not a mistake.** Measured against
    Compose 5.5.0 with two included files declaring the same service:

    - The *including* document overrides everything it includes.
    - An *earlier* ``include:`` entry overrides a later one — the reverse of
      ``-f a -f b``, where later wins.
    - But within one object-form ``path:`` list, later wins again, because
      that list is one project assembled from several files.

    So entries are reversed before folding and the primary goes last, while a
    single entry's own list folds forwards. The tell is the sequence order:
    with ``cap_add: [NET_ADMIN]`` in the first entry and ``[SYS_TIME]`` in the
    second, Compose ships ``[SYS_TIME, NET_ADMIN]`` — the later file's entry
    first, which is exactly ``merge_values``' base-first rule with the later
    document as the base. Getting this backwards reports the wrong image and
    the wrong user for a duplicated service, and nothing in the output says so.

    A merged document is a whole document, not a services map: an included
    file's top-level ``networks:`` and ``volumes:`` reach the project, verified
    on the same fixture.

    None of the above is grounded by this comment any more. Each ordering has a
    case in ``tests/test_include.py``, and ``tests/test_oracle_harness.py``
    re-derives all of them from the binary on every run over generated projects
    that combine ``include:`` with overlays, ``extends:`` and ``.env`` — which
    is what caught the two orderings this docstring used to get wrong (#800,
    #807).
    """
    entries = _include_entries(data)
    if not entries:
        return data, lines, [], {}

    gaps: list[str] = []
    resolved: list[Document] = []
    # A file named again under the same project directory folds in exactly
    # what it did the first time, and folding a document twice changes nothing
    # (keyed entries replace, appended ones deduplicate, scalars are equal), so
    # the repeat is skipped. Listing one 100 KB file 64 times — inside both
    # reference caps — re-parsed and re-merged it 64 times: 45 s.
    folded: set[tuple[str, str, tuple[str, ...] | None]] = set()

    for entry in entries:
        documents: list[Document] = []
        # The entry is one sub-project with one project directory, so every
        # file in it resolves its relative paths against the same place — not
        # against its own directory. See :class:`_IncludeEntry`.
        entry_dir, unplaced = _entry_directory(entry, project_dir, prefix)
        # Read once for the entry, and only when its files will be: an entry
        # that cannot be placed is a gap already, and `--no-env` reads no
        # environment file of any kind.
        env_texts: tuple[str, ...] | None = None
        if use_env and not unplaced:
            env_texts, env_gaps = _read_entry_env_files(
                entry, project_dir=project_dir, prefix=prefix, budget=budget
            )
            gaps.extend(env_gaps)
        for reference in entry.references:

            def _gap(
                reason: str, *, compose_refuses: bool = False, _ref: str = reference
            ) -> None:
                message = (
                    f"'include: {_ref}' was not resolved because {reason}, so "
                    "services from it were not linted."
                )
                gaps.append(ComposeRefusesGap(message) if compose_refuses else message)

            if unplaced:
                _gap(unplaced)
                continue
            if depth >= MAX_REFERENCE_DEPTH:
                _gap(f"the chain is deeper than {MAX_REFERENCE_DEPTH} files")
                continue
            if _REMOTE_REFERENCE.match(reference):
                # Compose fetches a git or OCI include over the network; a
                # linter reading the checkout cannot, so it stays a gap. Said
                # as such, rather than as a local file that was not found.
                _gap(
                    "it is a remote resource (git or OCI), which compose-lint "
                    "does not fetch"
                )
                continue
            target, why = _locate_reference(reference, project_dir, prefix)
            if target is None:
                _gap(why)
                continue
            step = str(target.absolute())
            if step in chain:
                _gap(
                    "the include chain returns to a file it already pulled in",
                    compose_refuses=True,
                )
                continue
            identity = (step, str(entry_dir), entry.env_files)
            if identity in folded:
                continue
            folded.add(identity)
            if not budget.spend_file():
                _gap(f"the document opens more than {MAX_REFERENCE_FILES} files")
                continue

            try:
                content = read_text_bounded(target, newline="", within=project_dir)
            except OutsideProjectError:
                _gap(f"it {OUT_OF_REACH}")
                continue
            except FileNotFoundError:
                _gap("the file was not found", compose_refuses=True)
                continue
            except UnicodeDecodeError as exc:
                # A ValueError, not an OSError, so it walked past the clause
                # below: a traceback and exit 1, with an empty JSON or SARIF
                # document, for the same input a gap reports on the main file.
                _gap(f"it is not valid UTF-8 (byte {exc.start})")
                continue
            except (UnsafeFileError, OSError) as exc:
                _gap(f"it could not be read safely ({exc})")
                continue

            target_dir = target.absolute().parent
            own_layer: Path | _EnvFiles = entry_dir or target_dir
            if env_texts is not None:
                own_layer = _EnvFiles(entry_dir or target_dir, env_texts)
            try:
                inc_data, inc_lines, inc_resets, inc_overrides, inc_gaps = _loads_full(
                    content,
                    # An included document is one half of a merge, like a
                    # cross-file `extends:` base: Compose 5.5.0 includes a file
                    # declaring only `volumes:` and deploys the rest unaltered,
                    # so a fragment contributes its keys rather than being a
                    # gap. A v1-shaped or own-config document still raises.
                    merging=True,
                    empty_ok=True,
                    # The entry's project directory, which for a single-path
                    # entry *is* this file's own directory. The two only differ
                    # inside an object-form `path:` list.
                    base_dir=entry_dir or target_dir,
                    use_env=use_env,
                    project_dir=project_dir,
                    # The included sub-project's own `.env` sits *under* the
                    # including project's: it supplies names that one does not
                    # define, and loses every name they share. Read from the
                    # entry's directory, not the file's — they differ only
                    # inside an object-form `path:` list, and there it is the
                    # entry's that Compose reads (see `_IncludeEntry`). An entry
                    # that names an `env_file:` supplies those files in the
                    # `.env`'s place (see `_EnvFiles`).
                    env_dirs=(own_layer, *(env_dirs or (base_dir,))),
                    budget=budget,
                    repeats=repeats,
                    env_seen=env_seen,
                    depth=depth + 1,
                    include_chain=(*chain, step),
                    document_path=target,
                )
            except ComposeError as exc:
                _gap(f"it is not a Compose document compose-lint can read ({exc})")
                continue

            gaps.extend(inc_gaps)
            documents.append(
                Document(
                    path=str(target),
                    data=inc_data,
                    lines=inc_lines,
                    resets=inc_resets,
                    overrides=inc_overrides,
                    sources=_carried_sources(inc_lines),
                )
            )

        if documents:
            resolved.append(_folded(documents))

    if not resolved:
        return data, lines, gaps, {}

    # A service an included document declares with `extends:` arrived already
    # merged, against that document's own directory and `!reset` paths. The
    # including document's `extends:` passes must not resolve it a second time
    # — against *this* directory, where the base file is missing (a false gap)
    # or is a different file (a merge Compose never makes). Unless the
    # including document names its own `extends:` for it, which then wins.
    # The same holds for a job, which an included document resolves in its own
    # job pass.
    already: dict[str, frozenset[str]] = {}
    for section in ("services", "jobs"):
        own = data.get(section)
        own_section = own if isinstance(own, dict) else {}
        names: set[str] = set()
        for document in resolved:
            included = document.data.get(section)
            if not isinstance(included, dict):
                continue
            for name, config in included.items():
                mine = own_section.get(name)
                if (
                    isinstance(config, dict)
                    and "extends" in config
                    and not (isinstance(mine, dict) and "extends" in mine)
                ):
                    names.add(str(name))
        already[section] = frozenset(names)

    primary = Document(path=str(document_path), data=data, lines=lines)
    merged = merge_documents([*reversed(resolved), primary])
    return merged.data, merged.lines, gaps, already


def _carried_sources(lines: dict[str, int]) -> dict[str, str] | None:
    """Provenance already recorded in ``lines``, as a ``sources`` map.

    A document that itself merged others carries lines naming *their* files.
    Without seeding ``sources``, the next merge credits every one of them to
    the file this hop opened.
    """
    carried = {
        path: line.source
        for path, line in lines.items()
        if isinstance(line, SourcedLine) and line.source is not None
    }
    return carried or None


def _folded(documents: list[Document]) -> Document:
    """Merge one ``include:`` entry's own file list, later winning."""
    if len(documents) == 1:
        return documents[0]
    merged = merge_documents(documents)
    return Document(
        path=documents[0].path,
        data=merged.data,
        lines=merged.lines,
        sources=merged.sources,
    )


def _resolve_cross_file_extends(
    data: dict[str, Any],
    lines: dict[str, int],
    *,
    document_path: Path,
    project_dir: Path,
    env_dirs: tuple[Path | _EnvFiles, ...],
    use_env: bool,
    budget: _ExtendsBudget,
    repeats: _RepeatBudget | None = None,
    env_seen: dict[str, dict[str, str]] | None = None,
    depth: int,
    chain: tuple[tuple[str, str], ...],
    prefix: tuple[str, ...],
    resets: frozenset[str] = frozenset(),
    overrides: frozenset[str] = frozenset(),
    skip: frozenset[str] = frozenset(),
    section: str = "services",
) -> list[str]:
    """Merge every resolvable cross-file ``extends:`` base into ``data``.

    Returns one message per reference that stayed a coverage gap, each naming
    *which* residual it hit (ADR-036 decision 7) rather than the single
    "is not resolved" sentence every shape shared before.

    Two directories, deliberately different, both verified against Compose
    5.5.0 on a synthetic fixture:

    - The base's **relative paths** resolve against the *base file's* own
      directory. ``./cfg`` in ``shared/base.yml`` mounts ``shared/cfg``, not a
      ``cfg`` beside the extending file. The spec's "relative to the location
      of the main Compose file" describes the ``file:`` value itself, not the
      paths inside what it points at.
    - The base's **interpolation** reads the *project's* ``.env``, not one
      sitting beside the base. With ``TAG`` set in the project's ``.env`` and
      differently in ``shared/.env``, Compose ships the project's value; with
      no project ``.env`` at all it ships the ``${TAG:-none}`` default and
      never looks in ``shared/``. (``include:`` differs — an included file's
      own ``.env`` *is* read, under the project's — which is why ``env_dirs``
      is a layered list rather than one directory.)

    Containment is always measured against ``project_dir``, the containment
    root of the file the run was pointed at — never against the base's own
    directory, which a chain could otherwise walk outwards one hop at a time.

    ``section`` is ``"jobs"`` for the job pass, and the base is looked up in
    the same section of the other file: measured on Compose 5.8.0, a job's
    ``extends: {file: base.yml, service: x}`` takes ``jobs.x`` from
    ``base.yml`` even when that file also declares a service ``x``, and fails
    with "no jobs section" when the file declares only services. (Compose
    before 5.8.0 took ``services.x`` instead; compose-go 2.17.0 changed it.)
    """
    services = data.get(section)
    if not isinstance(services, dict):
        return []
    noun = "job" if section == "jobs" else "service"
    gaps: list[str] = []
    # Grouped by the reference and the reason it failed, not emitted per
    # service: a monorepo root where nine services extend the same absent file
    # has one thing wrong with it, and nine near-identical lines describe it no
    # better than one. Two services failing for *different* reasons still get a
    # line each, which is the distinction the grouping has to keep.
    refused: dict[tuple[str, str], list[str]] = {}
    # The references Compose refuses as well (see `ComposeRefusesGap`).
    refused_by_compose: set[tuple[str, str]] = set()
    # The child's `!reset` and `!override` paths go with it: without them the
    # merge kept hardening the child deleted, and concatenated a grant the
    # child replaced.
    child_doc = Document(
        path=str(document_path),
        data=data,
        lines=lines,
        resets=resets,
        overrides=overrides,
    )

    for name in list(services):
        if name in skip:
            continue
        ref = _extends_file_ref(services[name])
        if ref is None:
            continue
        reference, base_service = ref

        def _gap(
            reason: str,
            *,
            compose_refuses: bool = False,
            _name: str = name,
            _ref: str = reference,
        ) -> None:
            refused.setdefault((_ref, reason), []).append(_name)
            if compose_refuses:
                refused_by_compose.add((_ref, reason))

        if not isinstance(base_service, str) or not base_service:
            _gap("it names no 'service:' to inherit", compose_refuses=True)
            continue
        if depth >= MAX_REFERENCE_DEPTH:
            _gap(f"the chain is deeper than {MAX_REFERENCE_DEPTH} files")
            continue

        target, why = _locate_reference(reference, project_dir, prefix)
        if target is None:
            _gap(why)
            continue
        # A cycle is keyed on (file, service): Compose lets two services in one
        # file extend different bases in the same other file, so the file alone
        # would refuse a legal document.
        step = (str(target.absolute()), base_service)
        if step in chain:
            _gap(
                "the chain returns to a base it already inherited",
                compose_refuses=True,
            )
            continue
        if not budget.spend_file():
            _gap(f"the document opens more than {MAX_REFERENCE_FILES} files")
            continue

        try:
            content = read_text_bounded(target, newline="", within=project_dir)
        except OutsideProjectError:
            _gap(f"it {OUT_OF_REACH}")
            continue
        except FileNotFoundError:
            _gap("the file was not found", compose_refuses=True)
            continue
        except UnicodeDecodeError as exc:
            # See the same clause in `_resolve_includes`.
            _gap(f"it is not valid UTF-8 (byte {exc.start})")
            continue
        except (UnsafeFileError, OSError) as exc:
            _gap(f"it could not be read safely ({exc})")
            continue

        try:
            base_data, base_lines, _, _, base_gaps = _loads_full(
                content,
                base_dir=target.absolute().parent,
                merging=True,
                use_env=use_env,
                project_dir=project_dir,
                env_dirs=env_dirs,
                budget=budget,
                repeats=repeats,
                env_seen=env_seen,
                depth=depth + 1,
                chain=(*chain, step),
                document_path=target,
                extends_service=base_service,
                extends_section=section,
            )
        except ComposeError as exc:
            _gap(f"it is not a Compose document compose-lint can read ({exc})")
            continue

        base_units = base_data.get(section)
        if not isinstance(base_units, dict) or base_service not in base_units:
            _gap(f"it declares no {noun} '{base_service}'", compose_refuses=True)
            continue

        gaps.extend(base_gaps)
        # A base reached through another base carries lines that already name
        # their own file. Without seeding `sources`, the merge would credit
        # every one of them to the file this hop opened.
        inherited = {
            path: line.source
            for path, line in base_lines.items()
            if isinstance(line, SourcedLine) and line.source is not None
        }
        base_doc = Document(
            path=str(target),
            data=base_data,
            lines=base_lines,
            sources=inherited or None,
        )
        merged, merged_lines, _ = merge_service_from(
            base_doc, base_service, child_doc, name, section=section
        )
        services[name] = merged
        lines.update(merged_lines)

    for (reference, reason), names in refused.items():
        listed = ", ".join(repr(name) for name in sorted(names))
        message = (
            f"cross-file 'extends: {{file: {reference}}}' was not merged "
            f"because {reason}, so {listed} "
            f"{'was' if len(names) == 1 else 'were'} graded without the "
            "inherited base."
        )
        gaps.append(
            ComposeRefusesGap(message)
            if (reference, reason) in refused_by_compose
            else message
        )
    return gaps


def _lexical_join(base_dir: PurePath, source: str) -> str:
    """Join ``source`` onto ``base_dir`` lexically, in POSIX notation.

    Claims are deploy-host-independent (ADR-023), so the math is done on
    path *segments*, never through the lint host's path semantics. On a
    POSIX lint host the result is byte-identical to
    ``os.path.normpath(os.path.join(base_dir, source))`` — the behavior
    re-measured against Compose 5.5.0. On Windows the drive or UNC
    anchor is dropped and the result is still ``/``-rooted: a climb that
    saturates the anchor names ``/`` — the root of whatever filesystem
    contains the compose file at deploy time, which is the fact the rules
    grade (the deploy host may be the Windows machine itself, where that
    root is the containing drive or share, or a Linux host the file is
    headed for, where it is ``/``).

    Compose sources use ``/`` separators on every platform, so tokens are
    split on ``/`` only; ``..`` saturates at the root, as ``normpath``
    does.
    """
    segments: list[str] = []
    base_tokens = base_dir.parts[1:] if base_dir.is_absolute() else base_dir.parts
    for token in (*base_tokens, *source.split("/")):
        if token in ("", "."):
            continue
        if token == "..":
            if segments:
                segments.pop()
            continue
        segments.append(token)
    return "/" + "/".join(segments)


def _resolved_bind_source(source: str, base_dir: PurePath) -> str | None:
    """The host path a relative or ``~`` bind source names, else ``None``.

    Compose resolves a relative source (``./x``, ``../x``, ``.``, ``..``)
    against the directory holding the compose file, and expands a leading
    ``~`` to the invoking user's home. Both re-measured against Compose 5.5.0:
    a bind source with twelve ``..`` segments resolves to the host root
    filesystem, and ``~:/probe`` to the home directory.

    Resolution is lexical segment math in POSIX notation on every platform
    (ADR-023): what a source names is a fact about the *document*, not about
    the machine that happens to be linting it — the same file is routinely
    linted on a laptop and deployed on a server. ``~`` sources are left as
    written on every platform: whose home ``~`` names is a deploy-host fact,
    and the rules claim the *spelling* instead (``~/.ssh`` is the deploying
    user's credential directory, whoever that is — see CL-0013), which made
    the old expand-against-the-linting-user proxy unnecessary (#602).

    ``~user`` is deliberately left as written, but *not* because Compose
    ignores it. Re-measured against Compose 5.5.0: Compose strips the
    ``~`` and joins the remainder onto the invoking user's ``$HOME``, so
    ``~root/.ssh`` becomes ``$HOME/root/.ssh`` and ``~someone/x`` becomes
    ``$HOME/someone/x``. It never resolves another account's home directory.
    Reproducing that would mean asserting a host path from the *linting*
    user's environment for a spelling that almost always indicates the author
    meant a different account, so the source is left alone and no host path is
    claimed for it.

    Anything else — an absolute path, a named volume, an unresolved
    ``${VAR}``, a relative source with no absolute ``base_dir`` to resolve
    against — is returned as ``None`` and left exactly as written.
    """
    # Resolve "${VAR:-default}" first, so the shapes below see the path the
    # file actually ships. The two compose: "${DATA:-./data}" is a relative
    # source, "${SOCK:-/var/run/docker.sock}" an absolute one.
    substituted = substitute_defaults(source)
    if substituted is None:
        return None  # a reference with no default -- not knowable from this file
    if substituted != source:
        resolved = _resolved_bind_source(substituted, base_dir)
        # An absolute default resolves to itself, which the recursion reports as
        # None (nothing to rewrite); the substitution still has to be applied.
        return resolved if resolved is not None else substituted
    if source.startswith("~"):
        return None  # claimed by spelling in the rules, never expanded (#602)
    if source in {".", ".."} or source.startswith(("./", "../")):
        if not base_dir.is_absolute():
            return None
        return _lexical_join(base_dir, source)
    return None


# The one subtree a `.env` value never reaches. See the function below for why
# position rather than a marker on the value is the robust test.
ENVIRONMENT_KEY = "environment"


def _cannot_fit(value: str, supplied: Mapping[str, str], remaining: int) -> bool:
    """Whether substituting ``value`` must grow the document past ``remaining``.

    A lower bound: each supplied name the value references is inserted at least
    once, except through ``${VAR:+word}``, which inserts ``word``. So a value
    this says cannot fit is occasionally one that would have, and it is then
    left as written, the conservative answer, and only once the budget is
    nearly spent.
    """
    floor = sum(
        len(supplied[name]) for name in reference_names(value) if name in supplied
    )
    return floor > remaining + len(value)


def _substitute_interpolation_defaults(
    data: Any,
    env: Mapping[str, str] | None = None,
    *,
    record: dict[str, dict[str, str]] | None = None,
    starved: list[str] | None = None,
    oversized: list[str] | None = None,
) -> None:
    """Rewrite every string leaf to the value Compose ships.

    Classification has to happen *after* canonicalization, not before. With
    substitution wired into a single call site (bind sources), every other rule
    compared its dangerous-value set against the literal text ``"${P:-true}"``
    and found no match, while Compose deploys exactly ``true`` — verified with
    ``docker compose config`` for ``privileged``, ``network_mode``, ``user``,
    ``cap_add``, ``security_opt``, ``devices`` and image tags. Normalizing once
    here is what keeps that from being re-litigated per rule: a rule that adds a
    dangerous literal to its set gets the interpolated spellings for free, and
    cannot forget to.

    Only *values* are rewritten. Mapping keys are left alone because the
    ``lines`` map is keyed by the raw key path, and rewriting a key would break
    every line lookup that indexes it.

    A reference with no default (``${VAR}``) is left exactly as written unless
    ``env`` supplies it: :func:`substitute_defaults` returns ``None`` for it, and
    inventing a value would invent a finding. Walks are memoized by ``id`` so a
    document built from YAML aliases is visited once per distinct object rather
    than once per path through the alias graph.

    **``environment:`` values are never resolved from ``env``** (ADR-026 §2).
    Everywhere else in a Compose document a value describes *what is deployed* --
    a mount source, a port, an image, a privilege -- and a ``.env`` is entitled to
    answer that. An ``environment:`` value is the payload itself, and the only
    rules that read one (CL-0020, CL-0021) grade *how sensitive it is*, which is
    a question about the document rather than the deployment. Resolving there
    would make CL-0021 flag the very pattern its own fix text recommends:
    ``DATABASE_URL: postgres://user:${DB_PASSWORD}@host/db`` is the remediation,
    and a ``.env`` supplying ``DB_PASSWORD`` would turn it back into a finding.

    Skipping by position rather than by marking the value is deliberate. ADR-026
    §2 described a ``str`` subclass carrying the written spelling, but a subclass
    does not survive string operations: CL-0021 splits a list-form entry on
    ``=`` and CL-0001 splits a volume on ``:``, so the marker would be gone in
    exactly the places that need it. ``environment:`` is the one subtree whose
    values are payload by definition, which makes position the robust test.
    The ADR is amended to match.

    Written defaults are unaffected there: ``${PW:-changeme}`` still resolves,
    because a default is committed in the file and ships to every clone.

    ``record`` collects, for each value a ``.env`` changed, the names and values
    it used, keyed by the substituted text. Rules classify the substituted
    value, and the engine uses this to quote ``${NAME}`` in their messages
    instead of the value: a ``.env`` is often written by CI and holds secrets,
    and the report reaches the job log, JSON and Code Scanning.

    ``starved`` collects each value the budget below left as written although
    substitution would have changed it. Rules grade that value as written, not
    as deployed, so the caller reports it as a coverage gap. ``oversized``
    collects each value left as written because it is too long or too deeply
    nested to resolve at all (ADR-026 §3), for the same reason.
    """
    seen: set[int] = set()
    # Each value is bounded (MAX_SUBSTITUTED_LEN); the document was not. One
    # 130 KB `.env` value referenced as `${X}b` in 20,000 labels was a 389 KB
    # file that substituted to 2.6 GB. Identical leaves now share one result,
    # and what substitution adds to the document is budgeted: past
    # MAX_SUBSTITUTED_TOTAL a value stays as written and is reported through
    # ``starved``: the value was resolvable, and only the budget stopped it.
    results: dict[tuple[str, bool], str] = {}
    remaining = [MAX_SUBSTITUTED_TOTAL]

    def resolve(value: str, supplied: Mapping[str, str] | None) -> str:
        key = (value, supplied is None)
        cached = results.get(key)
        if cached is not None:
            return cached
        if supplied and _cannot_fit(value, supplied, remaining[0]):
            # Building a value only to discard it cost its full size per leaf:
            # 40,000 distinct references to one 130 KB value took seconds after
            # the budget was spent.
            if starved is not None:
                starved.append(value)
            results[key] = value
            return value
        substituted = substitute_defaults(value, supplied)
        if substituted is None:
            if oversized is not None and exceeds_limits(value, supplied):
                oversized.append(value)
            result = value
        else:
            growth = len(substituted) - len(value)
            if growth > remaining[0]:
                if starved is not None:
                    starved.append(value)
                result = value
            else:
                remaining[0] -= max(growth, 0)
                result = substituted
                if record is not None and supplied:
                    used = {
                        name: supplied[name]
                        for name in reference_names(value)
                        if supplied.get(name) and supplied[name] in substituted
                    }
                    if used:
                        record.setdefault(substituted, {}).update(used)
        results[key] = result
        return result

    def walk(node: Any, supplied: Mapping[str, str] | None) -> None:
        if isinstance(node, dict):
            if id(node) in seen:
                return
            seen.add(id(node))
            for key, value in node.items():
                below = None if key == ENVIRONMENT_KEY else supplied
                if isinstance(value, str):
                    node[key] = resolve(value, below)
                else:
                    walk(value, below)
        elif isinstance(node, list):
            if id(node) in seen:
                return
            seen.add(id(node))
            for index, value in enumerate(node):
                if isinstance(value, str):
                    node[index] = resolve(value, supplied)
                else:
                    walk(value, supplied)

    walk(data, env)


def _referenced_names(data: Any) -> set[str]:
    """Every ``${VAR}`` name a rule could consume, for the wanted-set filter.

    ``environment:`` is skipped for the same reason substitution skips it: a
    ``.env`` value never reaches there, so retaining one would keep a secret the
    run has no use for (ADR-026 §5).
    """
    seen: set[int] = set()
    found: set[str] = set()

    def walk(node: Any, under_env: bool) -> None:
        if isinstance(node, dict):
            if id(node) in seen:
                return
            seen.add(id(node))
            for key, value in node.items():
                below = under_env or key == ENVIRONMENT_KEY
                if isinstance(value, str):
                    if not below:
                        found.update(reference_names(value))
                else:
                    walk(value, below)
        elif isinstance(node, list):
            if id(node) in seen:
                return
            seen.add(id(node))
            for value in node:
                if isinstance(value, str):
                    if not under_env:
                        found.update(reference_names(value))
                else:
                    walk(value, under_env)

    walk(data, False)
    return found


def unresolved_mount_sources(data: dict[str, Any]) -> list[str]:
    """Bind sources that are entirely an unresolved reference, per service.

    Deliberately narrow. 22% of real Compose files carry *some* defaultless
    ``${VAR}`` in a value a rule reads, and saying so on all of them would be
    noise. This is the subset where the statement is unarguable: a source that
    is nothing but references Compose cannot substitute ships an empty source,
    and Compose then refuses to start at all --
    ``invalid spec: :/data: empty section between colons`` (verified). So the
    document being graded is not a configuration that deploys, and CL-0001 was
    never evaluated for it.

    Reported as a note rather than a coverage gap: ``--allow-partial-coverage``
    governs stack we *cannot* read, and this is a value nobody supplied. Making
    it exit 2 would fail a pipeline over a file that was already failing to
    deploy, which the run is not the right place to discover.
    """
    notes: list[str] = []
    for name, config in sorted(container_specs(data), key=lambda spec: spec[0]):
        volumes = config.get("volumes")
        if not isinstance(volumes, list):
            continue
        for volume in volumes:
            source = (
                _split_short_volume(volume)[0]
                if isinstance(volume, str)
                else volume.get("source")
                if isinstance(volume, dict)
                else None
            )
            if not isinstance(source, str) or not source:
                continue
            if ships_no_literal(source):
                notes.append(
                    f"service '{name}' mounts '{source}', which nothing "
                    "supplies a value for. Compose refuses to start a project "
                    "with an empty bind source, so this is not a configuration "
                    "that deploys and the mount rules were not evaluated for it."
                )
    return notes


def _split_short_volume(volume: str) -> tuple[str, str, str]:
    """Split ``source:target[:mode]`` at the separator, ignoring ``${...}``.

    A plain ``partition(":")`` splits inside the substitution:
    ``${DOCKER_SOCKET_PATH:-/var/run/docker.sock}:/s`` has its first colon in
    the ``:-``, yielding a source of ``${DOCKER_SOCKET_PATH``. That silently
    skipped every ``:-`` default -- the commonest spelling by far -- while the
    ``-`` form worked, which is exactly the sort of near-miss that looks
    correct in a test written around one example.

    Returns the same 3-tuple shape as :meth:`str.partition`.
    """
    depth = 0
    for i, ch in enumerate(volume):
        if ch == "{" and i and volume[i - 1] == "$":
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
        elif ch == ":" and not depth:
            return volume[:i], ":", volume[i + 1 :]
    return volume, "", ""


def _resolve_bind_sources(
    data: dict[str, Any],
    base_dir: Path,
    record: dict[str, dict[str, str]] | None = None,
) -> None:
    """Rewrite relative and ``~`` bind sources to the host paths they name.

    Left as written, neither shape reaches the host-path rules: ``../../../..``
    matches no entry in any path list, and the short-syntax pattern does not
    recognise a non-absolute source as a bind mount at all. A bind spelled with
    enough ``..`` segments therefore mounted the host root filesystem — the
    live ``docker.sock`` included — and was reported as a clean pass, the same
    defect class as the whole-root mount spelled ``/.``.

    This belongs here rather than in the rules because this is the only place
    that knows where the file sits: rules receive the parsed document and never
    learn its path. :func:`_resolve_in_file_extends` resolves the same way, for
    the same reason.

    A top-level ``secrets:`` or ``configs:`` ``file:`` is resolved the same
    way. Outside Swarm it is a read-only bind of that host file, and Compose
    5.5.0 resolves a relative ``file:`` against the compose file's directory
    exactly as it does a bind source: ``file: ../../../../etc/shadow`` ships as
    ``/etc/shadow``. Left relative, it never reached the host-path rules.

    ``record`` is what a ``.env`` substituted, keyed by the substituted text
    (:func:`_substitute_interpolation_defaults`). A source rewritten here is
    no longer that text, so the rewritten string is recorded under the same
    names: a finding about ``./${TOKEN}/docker.sock`` quotes the reference,
    exactly as one about the absolute spelling does.
    """

    def carried(written: str, rewritten: str) -> str:
        if record is not None and written in record:
            record.setdefault(rewritten, {}).update(record[written])
        return rewritten

    for channel in ("secrets", "configs"):
        block = data.get(channel)
        if not isinstance(block, dict):
            continue
        for spec in block.values():
            if not isinstance(spec, dict):
                continue
            file_value = spec.get("file")
            if isinstance(file_value, str):
                resolved = _resolved_bind_source(file_value, base_dir)
                if resolved is not None:
                    spec["file"] = carried(file_value, resolved)
    # Every container the document writes, not only services: a `pre_start`
    # hook or a job mounting `../../..` mounts the host root just the same
    # (ADR-040).
    for _name, service in container_specs(data):
        volumes = service.get("volumes")
        if not isinstance(volumes, list):
            continue
        for i, volume in enumerate(volumes):
            if isinstance(volume, str):
                source, sep, rest = _split_short_volume(volume)
                if not sep:
                    continue  # a lone name is an anonymous volume, not a bind
                resolved = _resolved_bind_source(source, base_dir)
                if resolved is not None:
                    volumes[i] = carried(volume, f"{resolved}:{rest}")
            elif isinstance(volume, dict):
                source_value = volume.get("source")
                if isinstance(source_value, str):
                    resolved = _resolved_bind_source(source_value, base_dir)
                    if resolved is not None:
                        volume["source"] = carried(source_value, resolved)


def load_compose(
    path: str | Path, *, use_env: bool = True
) -> tuple[dict[str, Any], dict[str, int]]:
    """Load and validate a Docker Compose file.

    Returns a tuple of (data, lines) where data is the parsed Compose
    file as plain Python dicts with the line-map metadata stripped, and
    lines is a flat dict mapping dot-notation paths to line numbers.

    Callers that report coverage want :func:`load_compose_full`, which returns
    the same two values plus the references that stayed gaps.

    Raises:
        ComposeError: If the file is not valid YAML or not a valid Compose file.
        FileNotFoundError: If the file does not exist.
    """
    loaded = load_compose_full(path, use_env=use_env)
    return loaded.data, loaded.lines


@dataclass(frozen=True)
class Loaded:
    """One loaded document, plus what the run could not see of it."""

    data: dict[str, Any]
    lines: dict[str, int]
    # One message per cross-file reference that could not be followed, each
    # naming which residual it hit (ADR-036 decision 7).
    gaps: tuple[str, ...] = ()
    # Dotted paths this document deleted with `!reset`, each naming the file
    # that asked for it — always this one here. The same map `Merged` carries
    # for a fold, so `fix` reads one shape either way: a `!reset` deletes the
    # key from `data` whether or not a second document is merged, so an absence
    # rule fires on it and its fixer would write it straight back.
    resets: dict[str, str] = field(default_factory=dict)
    # For each value a `.env` changed, in this document or one it pulled in:
    # the substituted text, and the names and values it used. Classification
    # sees the substituted value; the report quotes the reference instead
    # (see :func:`compose_lint.engine.run_rules`).
    env_values: dict[str, dict[str, str]] = field(default_factory=dict)


def _selecting_layers(
    env_dir: str | Path | None, base_dir: Path
) -> tuple[Path | _EnvFiles, ...]:
    """The environment layers of a project a ``COMPOSE_FILE`` list selected.

    ``env_dir`` is the directory whose ``.env`` held the list and ``base_dir``
    the project directory, the first file's. Compose reads the first ``.env``
    to find the list, so what it sets is in force before the project's own
    ``.env`` is read, and the project's fills in only the names left unset.
    Measured on Compose 5.8.1 with ``COMPOSE_FILE=sub/base.yml``: ``P=true``
    in ``./.env`` beats ``P=false`` in ``sub/.env``, and a ``P`` set only in
    ``sub/.env`` still applies.

    Taking values from ``sub/.env`` alone graded ``privileged: ${P}`` as
    false while Compose deployed it true. Relative paths are not affected:
    they resolve against the first file's directory in both.

    Empty when the two are one directory, which is the usual case, and when
    the selecting ``.env`` cannot be read here (the selection reported that).
    """
    if env_dir is None:
        return ()
    selecting = Path(env_dir).absolute()
    if selecting == base_dir:
        return ()
    text = read_env_text(selecting, within=containment_root(selecting))
    if text is None:
        return ()
    # An `_EnvFiles` layer, outermost, so it wins every name it shares. Its
    # directory is the project's, which is the frame `env_file:` paths and
    # gap messages are read in.
    return (base_dir, _EnvFiles(base_dir, (text,)))


def load_compose_full(
    path: str | Path, *, use_env: bool = True, env_dir: str | Path | None = None
) -> Loaded:
    """Load a Compose file, reporting the references that stayed gaps.

    The coverage-reporting sibling of :func:`load_compose`. A cross-file
    ``extends:`` that resolves inside the project is merged, so it is not a gap
    and does not appear here; one that leaves, is missing, is interpolated or
    fails the bounded read does, with the reason stated.
    """
    filepath = Path(path)
    try:
        # newline="" disables universal-newline translation so the parser sees
        # the file's real bytes. read_text() would rewrite a lone \r (and CRLF)
        # to \n, which hid a lone \r from the ambiguous-break check below and,
        # worse, meant `check` and `fix` parsed *different* text for the same
        # file — `fix` has always read with newline="" to preserve line endings.
        # One read shape for both is the same principle as one line space.
        content = read_text_bounded(filepath, newline="")
    except UnsafeFileError as e:
        raise ComposeError(str(e)) from e
    except FileNotFoundError:
        raise
    except UnicodeDecodeError as e:
        # A non-UTF-8 file (e.g. latin-1) raises UnicodeDecodeError, a ValueError
        # subclass that the OSError handler below does not catch. Left uncaught it
        # would abort a whole directory sweep on one bad file; surface it as a
        # per-file ComposeError instead (issue #277 B2).
        raise ComposeError(f"Invalid encoding: file is not valid UTF-8 ({e})") from e
    except OSError as e:
        raise ComposeError(f"Cannot read file: {e}") from e

    # ``.absolute()`` first: the parent of a bare "docker-compose.yml" is ".",
    # and joining a relative source onto that leaves it relative, which is the
    # unresolved state this exists to remove.
    #
    # Deliberately *not* ``.resolve()``, which would follow symlinks. Compose
    # resolves a relative source lexically against the project directory as
    # given. Re-measured against Compose 5.5.0: for a compose file reached
    # through a symlinked directory, "../etc" is the parent of the *link* path,
    # not of the link's target. Resolving physically named a different host path
    # than the one Compose actually mounts, in either direction.
    base_dir = filepath.absolute().parent
    env_values: dict[str, dict[str, str]] = {}
    data, lines, resets, _, gaps = _loads_full(
        content,
        base_dir=base_dir,
        use_env=use_env,
        project_dir=containment_root(base_dir),
        env_dirs=_selecting_layers(env_dir, base_dir),
        document_path=filepath.absolute(),
        env_seen=env_values,
    )
    _refuse_bodiless_services(data)
    return Loaded(
        data=data,
        lines=lines,
        gaps=gaps,
        resets=dict.fromkeys(resets, str(path)),
        env_values=env_values,
    )


def _check_service_count(document: dict[Any, Any], *, folded: bool = False) -> None:
    """Refuse a document declaring more than ``MAX_SERVICES`` units.

    Run on each document as parsed, and again on one whose ``include:`` files
    have been folded in, so a stack cannot pass by spreading them across files.
    Hooks and jobs share the bound with services (ADR-040 §10): each is graded
    by every rule. 1.2.0 graded such a document's services only and warned;
    as that release announced, it is refused here now.
    """
    if count_units(document) > MAX_SERVICES:
        where = " once its 'include:' files are folded in" if folded else ""
        raise ComposeError(
            f"Not linted: this document declares more than {MAX_SERVICES} "
            f"services, hooks and jobs{where}, so it was not graded. The limit "
            "is far above any real Compose file."
        )


def _loads_full(  # noqa: PLR0913
    content: str,
    base_dir: Path | None = None,
    *,
    merging: bool = False,
    empty_ok: bool = False,
    use_env: bool = True,
    project_dir: Path | None = None,
    env_dirs: tuple[Path | _EnvFiles, ...] = (),
    budget: _ExtendsBudget | None = None,
    repeats: _RepeatBudget | None = None,
    env_seen: dict[str, dict[str, str]] | None = None,
    depth: int = 0,
    chain: tuple[tuple[str, str], ...] = (),
    include_chain: tuple[str, ...] = (),
    document_path: Path | None = None,
    extends_service: str | None = None,
    extends_section: str = "services",
) -> tuple[
    dict[str, Any], dict[str, int], frozenset[str], frozenset[str], tuple[str, ...]
]:
    """Parse and validate Compose from an in-memory string.

    The string form of :func:`load_compose`: identical YAML parsing, line
    capture, and Compose validation, but with no filesystem read. This lets the
    fix engine re-parse its own candidate output before persisting it (ADR-014's
    "leave a valid Compose file" safety net) without round-tripping through a
    temporary file.

    ``base_dir`` is the directory the content came from, and is what relative
    and ``~`` bind sources resolve against (see :func:`_resolve_bind_sources`).
    Omitted, those sources are left as written — correct for a caller that has
    no file, such as the fix engine's validation re-parse.

    Three roles rather than one directory, because a document reached through
    ``extends:`` or ``include:`` is read from a place that is not where its
    paths resolve and not where its values come from (ADR-036, verified
    against Compose 5.5.0): ``base_dir`` resolves its relative paths,
    ``env_dirs`` supplies its interpolated values, and ``project_dir`` is the
    containment root every reference it makes is measured against — the
    repository holding the file the run was pointed at, or that file's own
    directory when it is not in one (:func:`~compose_lint._safe_read
    .containment_root`, ADR-038). For a file at the root of its repository, all
    three are the same directory.

    ``env_dirs`` is a *list*, read in order with later winning, because the two
    constructs layer differently and both were measured:

    - An ``extends:`` base ignores a ``.env`` beside itself entirely and uses
      the extending document's environment, so it inherits ``env_dirs``
      unchanged.
    - An included file's own ``.env`` **is** read, but the project's wins on a
      name they both define, so it prepends its own directory.

    Returns the parsed document, its line map, the ``!reset`` and ``!override``
    paths a merge needs, and one message per cross-file reference that stayed a
    coverage gap.

    Raises:
        ComposeError: If the text is not valid YAML or not a valid Compose file.
    """
    # Refuse a document whose line numbering has no answer both sides agree on.
    # PyYAML breaks on a lone \r, U+0085, U+2028 and U+2029; editors, SARIF
    # viewers and CI annotators split on \n. compose-lint must report one line
    # number, and on such a document any choice is wrong for somebody — the fix
    # engine would splice at a line the user is not looking at. Refusing is the
    # only answer that cannot mislabel, and it costs nothing real: none of the
    # 5,417 files in the corpus contains one.
    ambiguous = find_ambiguous_break(content)
    if ambiguous is not None:
        line, description = ambiguous
        raise ComposeError(
            f"Ambiguous line break on line {line}: {description}. "
            "This is a line break to the YAML parser but not to editors, SARIF "
            "viewers or CI annotations, so no reported line number would be "
            "correct for both. Use LF or CRLF line endings and remove the "
            "character."
        )

    # LineLoader is a yaml.SafeLoader subclass — this call cannot
    # deserialize arbitrary Python objects. The assertion makes that
    # invariant explicit so a future refactor can't silently break it.
    assert issubclass(LineLoader, yaml.SafeLoader)  # noqa: S101
    # Constructing the loader is *inside* the try: `Reader.__init__` runs the
    # printable-character check, so a document carrying a C0 byte raises
    # `ReaderError` here rather than at `get_single_data()`. Built outside, that
    # walked straight past the fail-loud boundary and reached the CLI as an
    # unhandled traceback with exit 1.
    loader = None
    try:
        # Instantiate explicitly (instead of yaml.load) so we can read the
        # per-load seq_lines sidecar after parsing finishes.
        loader = LineLoader(content)  # noqa: S506  # nosec B506 - SafeLoader subclass
        raw = loader.get_single_data()
        seq_lines = loader._seq_lines
        raw_resets = loader._resets
        raw_overrides = loader._overrides
    except yaml.YAMLError as e:
        raise ComposeError(f"Invalid YAML: {describe_yaml_error(e)}") from e
    except RecursionError as e:
        # PyYAML's composer is recursive (compose_node -> compose_sequence_node
        # -> compose_node) with no built-in depth limit, so deeply-nested input
        # like `[[[[...]]]]` exhausts the interpreter stack from inside the
        # parser. RecursionError is a RuntimeError, not a YAMLError, so it
        # bypasses the wrapper above; surface it as ComposeError so the public
        # contract holds for all malformed input.
        raise ComposeError("Invalid YAML: input is too deeply nested") from e
    finally:
        if loader is not None:
            loader.dispose()

    if raw is None:
        if empty_ok:
            # An overlay or `include:` target with no content (empty, or only
            # comments) contributes nothing: Compose 5.5.0 accepts one as a
            # `-f` overlay, a COMPOSE_FILE entry, compose.override.yml or an
            # included file. Only the primary file and an `extends:` base,
            # which Compose refuses empty, keep the error.
            return {}, {}, frozenset(), frozenset(), ()
        raise ComposeError("Not a valid Compose file: file is empty")

    # Includes are followed only when the caller said where the project is;
    # a bare `loads()` with no directory has nothing to resolve against.
    resolving_includes = base_dir is not None and project_dir is not None
    _validate_compose(raw, merging=merging, include_resolvable=resolving_includes)
    _check_service_count(raw)

    # The post-parse passes recurse too, and the guard above covered only the
    # parse. A 2000-deep `extends:` chain, or a self-referential
    # `${A:-${A:-...}}` in a bind source, exhausted the stack *after* the loader
    # returned: a raw traceback, exit 1 where the contract says 2, and every
    # later file in the batch never linted. The fail-loud boundary has to cover
    # each pass that walks the document, not only the one that builds it.
    gaps: list[str] = []
    try:
        # One budget for this document and everything it pulls in, so an
        # included file cannot spend a fresh allowance.
        repeats = repeats if repeats is not None else _RepeatBudget()
        lines = _collect_lines(raw, seq_lines, repeats=repeats)
        dropped: list[str] = []
        reset_paths = _collect_tagged(raw, raw_resets, repeats=repeats, dropped=dropped)
        override_paths = _collect_tagged(
            raw, raw_overrides, repeats=repeats, dropped=dropped
        )
        if dropped:
            gaps.append(_dropped_directive_gap(dropped))
        data = _strip_lines(raw)
        # Canonicalize before anything classifies: rules and the extends and
        # bind-source passes below all see the value the file actually ships
        # (see that function's docstring for why this is document-wide).
        #
        # The `.env` is read *after* the document is parsed, because only the
        # document says which names are worth reading (ADR-026 §5). The names
        # come from outside `environment:` alone, so a credential the file
        # externalises is never even retained.
        # The primary file's directory: Compose's project directory, where the
        # project's own `.env` sits and the frame `env_file:` paths are read
        # in. An included document prepends its own directory to `env_dirs`,
        # so the last entry is always the primary's.
        outermost = env_dirs[-1] if env_dirs else base_dir
        own_dir: Path | None = (
            outermost.directory if isinstance(outermost, _EnvFiles) else outermost
        )
        supplied: Mapping[str, str] | None = None
        if use_env and base_dir is not None and own_dir is not None:
            wanted = _referenced_names(data)
            if wanted:
                layered, env_gaps = _layered_environment(
                    env_dirs or (base_dir,),
                    set(wanted),
                    project_dir=project_dir,
                    own=own_dir,
                )
                gaps.extend(gap for gap in env_gaps if gap not in gaps)
                supplied = layered or None
        starved: list[str] = []
        oversized: list[str] = []
        # Recorded whether or not the caller asked: the values reach this
        # run's messages either way (a gap names a substituted path), so the
        # output sinks are told what to quote back (see `_env_quote`).
        substituted: dict[str, dict[str, str]] = {} if env_seen is None else env_seen
        _substitute_interpolation_defaults(
            data, supplied, record=substituted, starved=starved, oversized=oversized
        )
        remember_env_values(substituted)
        if starved:
            gaps.append(_starved_substitution_gap(len(starved)))
        if oversized:
            gaps.append(_oversized_value_gap(len(oversized)))
        prefix: tuple[str, ...] = ()
        if base_dir is not None and project_dir is not None:
            # Where this document sits under the containment root, which is
            # what a reference it writes is relative to. Empty for a file at
            # the root of its repository.
            prefix = _under(base_dir, project_dir)
        # This document's own relative bind sources become absolute first, so
        # that every value either `include:` or `extends:` moves around below
        # is already resolved against the file that wrote it. Absolute sources
        # are left alone, so nothing arriving from another document is
        # re-resolved against this one's directory.
        if base_dir is not None:
            _resolve_bind_sources(data, base_dir, substituted)
        # Likewise its own `env_file:` paths, re-expressed against the primary
        # file's directory because that is where `resolve_env_files` reads them
        # from. Done here, once per document and before anything is folded in,
        # so a path arriving from a nested `include:` or `extends:` was already
        # rebased by the document that wrote it and is never rebased a second
        # time. A document in the project directory writes in that frame
        # already, and is left exactly as written.
        if base_dir is not None and project_dir is not None and own_dir is not None:
            own_prefix = _under(own_dir, project_dir)
            if prefix != own_prefix:
                _rebase_env_files(data, prefix, own_prefix)
        # `include:` folds in *before* either `extends:` pass, which is the
        # order Compose resolves them in — measured, and not the order a
        # reading of the docs suggests. An included document's contribution to
        # a service is visible to an `extends:` that names it; an overriding
        # document's is not:
        #
        #     include: -> extends: -> `-f` / compose.override merge
        #
        # Getting this backwards was silent rather than loud. A service
        # extending one that an included file hardens inherited the *unincluded*
        # version, so the absence rules reported hardening that was there and
        # the presence rules missed configuration that was. Each included
        # document was fully resolved in its own recursive load, so the fold
        # itself is a plain document merge with nothing left to re-resolve.
        already_resolved: frozenset[str] = frozenset()
        jobs_resolved: frozenset[str] = frozenset()
        if resolving_includes and project_dir is not None and base_dir is not None:
            data, lines, include_gaps, from_includes = _resolve_includes(
                data,
                lines,
                document_path=document_path or base_dir,
                base_dir=base_dir,
                project_dir=project_dir,
                env_dirs=env_dirs,
                use_env=use_env,
                budget=budget if budget is not None else _ExtendsBudget(),
                repeats=repeats,
                env_seen=env_seen,
                depth=depth,
                chain=include_chain,
                prefix=prefix,
            )
            already_resolved = from_includes.get("services", frozenset())
            jobs_resolved = from_includes.get("jobs", frozenset())
            gaps.extend(include_gaps)
            _check_service_count(data, folded=True)
        # A document opened as an `extends:` base resolves only the unit it
        # was opened for and the in-file bases that unit inherits from, as
        # Compose 5.5.0 does for a service and 5.8.0 for a job: a sibling's own
        # `extends:` is never followed, so one that points at a missing file,
        # or back into this file, is no gap in the project that extends a
        # different unit here. The other section is not resolved at all.
        if extends_service is not None:
            if extends_section == "jobs":
                already_resolved = already_resolved | _all_units(data, "services")
                jobs_resolved = jobs_resolved | _unwanted_services(
                    data, extends_service, "jobs"
                )
            else:
                already_resolved = already_resolved | _unwanted_services(
                    data, extends_service
                )
                jobs_resolved = jobs_resolved | _all_units(data, "jobs")
        # One allowance for every cross-file base this document opens, jobs'
        # and services' alike, as `_ExtendsBudget` intends.
        extends_budget = budget if budget is not None else _ExtendsBudget()
        # Cross-file bases merge before the in-file pass, so a service that
        # inherits from another service in this document inherits what that
        # service itself pulled in from elsewhere — the order Compose resolves
        # the two in.
        if base_dir is not None and project_dir is not None:
            gaps.extend(
                _resolve_cross_file_extends(
                    data,
                    lines,
                    document_path=document_path or base_dir,
                    project_dir=project_dir,
                    env_dirs=env_dirs or (base_dir,),
                    use_env=use_env,
                    budget=extends_budget,
                    repeats=repeats,
                    env_seen=env_seen,
                    depth=depth,
                    chain=chain,
                    prefix=prefix,
                    resets=reset_paths,
                    overrides=override_paths,
                    skip=already_resolved,
                )
            )
        gaps.extend(
            _resolve_in_file_extends(
                data,
                lines,
                resets=reset_paths,
                overrides=override_paths,
                skip=already_resolved,
                repeats=repeats,
            )
        )
        # Jobs (Compose 5.6) extend jobs, in this file or another (ADR-040 §5,
        # amended twice). In the same order as services, with the same tags:
        # the cross-file bases first, so a job inheriting another job inherits
        # what that one pulled in, and `!reset` / `!override` apply as they do
        # to a service (measured on Compose 5.8.0; before it, a job's merge
        # ignored both tags and took a cross-file base from `services:`).
        # A document opened as a service's `extends:` base resolves none of
        # its jobs: `jobs_resolved` names them all above.
        if base_dir is not None and project_dir is not None:
            gaps.extend(
                _resolve_cross_file_extends(
                    data,
                    lines,
                    document_path=document_path or base_dir,
                    project_dir=project_dir,
                    env_dirs=env_dirs or (base_dir,),
                    use_env=use_env,
                    budget=extends_budget,
                    repeats=repeats,
                    env_seen=env_seen,
                    depth=depth,
                    chain=chain,
                    prefix=prefix,
                    resets=reset_paths,
                    overrides=override_paths,
                    skip=jobs_resolved,
                    section="jobs",
                )
            )
        gaps.extend(
            _resolve_in_file_extends(
                data,
                lines,
                resets=reset_paths,
                overrides=override_paths,
                skip=jobs_resolved,
                repeats=repeats,
                section="jobs",
            )
        )
        if "include" in data and "services" not in data and "jobs" not in data:
            # Deferred from `_validate_compose`, and only for the document that
            # deferral applied to: an include-only file whose references could
            # not be followed linted nothing at all, and a verdict over nothing
            # is #516's false pass. Now that the attempt has been made the
            # refusal is honest and names what failed. A fragment with neither
            # key is a different bucket and is not reached from here.
            raise ComposeError(
                "Not a lintable target: this file's services all come from "
                "'include:', and none of those files could be read. " + " ".join(gaps)
            )
    except RecursionError as e:
        raise ComposeError(
            "Invalid Compose file: resolving the document is too deeply nested "
            "(check for a long `extends:` chain or a self-referential "
            "`${VAR}` default)"
        ) from e

    return data, lines, reset_paths, override_paths, tuple(gaps)


def _dropped_directive_gap(paths: list[str]) -> str:
    """The coverage gap for ``!reset``/``!override`` tags the line budget refused.

    See :data:`~compose_lint._limits.MAX_REPEATED_LINES`. A mapping reached by
    many paths spends the budget, and a tagged mapping reached again past it
    keeps its tags only on the paths already recorded, so the merge would keep
    what Compose replaces or deletes.
    """
    shown = paths[0] or "the document root"
    more = f" and {len(paths) - 1} more" if len(paths) > 1 else ""
    return (
        f"the !reset/!override tags at '{shown}'{more} were not applied, because "
        "the document repeats an aliased mapping past the line budget, so the "
        "services using them were graded on a merge Compose does not build."
    )


def _starved_substitution_gap(count: int) -> str:
    """The coverage gap for values the substitution budget left as written.

    See :data:`~compose_lint._limits.MAX_SUBSTITUTED_TOTAL`. Past it, a value
    that interpolation would have changed is graded as written, which is not
    the value Compose deploys.
    """
    noun = "value was" if count == 1 else "values were"
    budget = MAX_SUBSTITUTED_TOTAL // (1024 * 1024)
    return (
        f"{count} interpolated {noun} left as written, because substitution "
        f"would add more than {budget} MiB to this document, so the services "
        "using them were graded on values Compose does not deploy."
    )


def _refuse_bodiless_services(data: dict[str, Any]) -> None:
    """Refuse a service that is still bodiless once everything is folded in.

    A merge half may write ``web:`` with no body, which Compose 5.5.0 merges as
    "no changes to web" when another file defines it. One that nothing
    defines reached the rules as ``None`` and crashed every one of them (exit
    2, ``rule_crash``); Compose refuses it ("must be a mapping"), so the run
    reports that instead.
    """
    for key, noun in (("services", "service"), ("jobs", "job")):
        block = data.get(key)
        if not isinstance(block, dict):
            continue
        for name, config in block.items():
            if name is not _LINES and config is None:
                raise ComposeError(
                    f"Not a valid Compose file: {noun} '{name}' has no body, and "
                    f"no other file defines it (Compose: {key}.{name} must be a "
                    "mapping)"
                )


def _oversized_value_gap(count: int) -> str:
    """The coverage gap for values too long or too deep to interpolate.

    ADR-026 §3, amended: a value longer than ``MAX_SCAN_LEN``, nested deeper
    than the resolver follows, or resolving past ``MAX_SUBSTITUTED_LEN`` is
    left as written. Compose resolves it, so a rule that grades the written
    spelling (``${X:-}true`` is not ``true``) misses what deploys.
    """
    noun = "value was" if count == 1 else "values were"
    scan = MAX_SCAN_LEN // 1024
    return (
        f"{count} interpolated {noun} left as written, because each is longer "
        f"than {scan} KiB or nests or expands too far to resolve, so the "
        "services using them were graded on values Compose does not deploy."
    )


# An `include:` Compose resolves over the network: a URL (`https://…git`,
# `oci://…`) or an scp-style git address (`git@host:repo`).
_REMOTE_REFERENCE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|git@)")


def _unread_env_gap(
    directory: Path, project_dir: Path | None, *, own: Path
) -> str | None:
    """The coverage gap for an included document's ``.env`` that exists unread.

    Compose reads an included file's own ``.env`` and deploys what it sets, so
    one that is there but cannot be read (not UTF-8, over the read cap,
    resolving outside the repository) leaves values this run never graded. That
    used to be silent: the document was linted as though the file were absent.

    The project's own ``.env`` — the one beside ``own``, the file the run was
    pointed at — is not reported here. File selection reads it first and
    reports it once per run, whether or not a document references anything it
    sets. ``project_dir`` is the containment root the path is shown against.
    """
    if project_dir is None or _same_directory(directory, own):
        return None
    failure = env_read_failure(directory, within=project_dir)
    if failure is None:
        return None
    try:
        shown = (directory.absolute() / ENV_FILENAME).relative_to(
            project_dir.absolute()
        )
    except ValueError:  # pragma: no cover - env_dirs never leave the root
        shown = directory / ENV_FILENAME
    message = (
        f"'{shown.as_posix()}' was not read because {failure}, so the values "
        "it supplies to the documents beside it were not graded."
    )
    return announced(message) if isinstance(failure, AnnouncedGap) else message


def _under(directory: Path, root: Path) -> tuple[str, ...]:
    """``directory`` as segments under ``root``, lexically; empty at the root."""
    try:
        return tuple(directory.absolute().relative_to(root.absolute()).parts)
    except ValueError:  # pragma: no cover - the read gate refuses first
        return ()


def _same_directory(left: Path, right: Path) -> bool:
    """Whether two directories are one, compared lexically as ADR-023 keys paths."""
    return os.path.normpath(left.absolute()) == os.path.normpath(right.absolute())


def loads(
    content: str, base_dir: Path | None = None, *, use_env: bool = True
) -> tuple[dict[str, Any], dict[str, int]]:
    """Parse Compose from a string, returning ``(data, lines)``.

    The public string entry point. :func:`_loads_full` additionally reports the
    paths deleted by ``!reset``, which only a merge needs, and the coverage
    gaps only a caller that reports them needs.

    A caller that supplies ``base_dir`` is describing a document that sits
    there, so that directory is also the project its references are contained
    to — which is what makes ``fix``'s verification re-parse grade the same
    merged configuration the first parse graded. Without it the re-parse would
    see the patched text with every cross-file base missing, and read the
    base's findings disappearing as something the patch did.
    """
    data, lines, _, _, _ = _loads_full(
        content,
        base_dir=base_dir,
        use_env=use_env,
        project_dir=None if base_dir is None else containment_root(base_dir),
    )
    return data, lines


def load_document(
    path: str | Path,
    *,
    use_env: bool = True,
    project_dir: Path | None = None,
    overlay: bool = False,
    env_dir: str | Path | None = None,
) -> Document:
    """Load one Compose file as a :class:`Document` ready to merge.

    The merge-aware sibling of :func:`load_compose`: same parse, same
    validation, but it keeps the ``!reset`` deletions that only matter once a
    second document is folded in.

    ``project_dir`` is the directory the document's relative paths and ``.env``
    resolve against, defaulting to the file's own. In a merge it is the
    *first* file's directory for every document: Compose 5.5.0, given
    ``-f compose.yml -f ops/dev.yml``, resolves the overlay's bind sources,
    ``env_file:`` and ``extends: {file:}`` against the first file's directory
    and interpolates it from that directory's ``.env``, never from ``ops/``.
    """
    filepath = Path(path)
    try:
        content = read_text_bounded(filepath, newline="")
    except UnsafeFileError as e:
        raise ComposeError(str(e)) from e
    except UnicodeDecodeError as e:
        raise ComposeError(f"Invalid encoding: file is not valid UTF-8 ({e})") from e
    except OSError as e:
        raise ComposeError(f"Cannot read file: {e}") from e
    base_dir = project_dir or filepath.absolute().parent
    env_values: dict[str, dict[str, str]] = {}
    data, lines, resets, overrides, gaps = _loads_full(
        content,
        base_dir=base_dir,
        merging=True,
        # Any file of a merged set may be empty (`load_merged` refuses a set
        # that is empty as a whole).
        empty_ok=overlay,
        use_env=use_env,
        project_dir=containment_root(base_dir),
        env_dirs=_selecting_layers(env_dir, base_dir),
        document_path=filepath.absolute(),
        env_seen=env_values,
    )
    return Document(
        path=str(path),
        data=data,
        lines=lines,
        resets=resets,
        overrides=overrides,
        gaps=gaps,
        env_values=env_values,
        # `_loads_full` may already have folded `include:` or a cross-file
        # `extends:` into this document, so `lines` can name other files. Seed
        # `sources` from it or the next merge credits all of them to `path`.
        sources=_carried_sources(lines),
    )


def load_merged(
    paths: list[str | Path],
    *,
    use_env: bool = True,
    env_dir: str | Path | None = None,
) -> Merged:
    """Load and merge several Compose files into the configuration Compose runs.

    Later paths override earlier ones, which is the order Compose itself uses
    for ``-f a -f b`` and for a base file plus its ``compose.override.yml``.

    A structural fragment overlay is merged into the result rather than
    treated as grounds for skipping the project (#671): the base beside it
    is perfectly lintable, and ADR-025 grades what Compose runs. A set where
    *every* document is a fragment still raises
    :class:`ComposeNotApplicableError` — there is nothing to lint, and
    merging them would report a vacuous PASS under the primary path.

    The other two not-applicable buckets go the opposite way (#673). A
    v1-shaped or own-config document anywhere in the set raises
    :class:`ComposeFileError`, naming the file that caused it, because
    Compose refuses such a project outright: there is no deployable
    configuration for ADR-025 to grade, so a skip at exit 0 would claim a
    stack passed that was never read. Linted on its own each still skips
    quietly, which is ADR-013 and unchanged.
    """
    documents: list[Document] = []
    # One project directory for the whole set, the first file's, as Compose
    # takes it (see `load_document`). An overlay under `ops/` loaded against
    # its own directory read `ops/.env` and mounted `ops/data` for `./data`.
    project = Path(paths[0]).absolute().parent if paths else None
    for path in paths:
        try:
            documents.append(
                load_document(
                    path,
                    use_env=use_env,
                    project_dir=project,
                    overlay=True,
                    env_dir=env_dir,
                )
            )
        except ComposeNotApplicableError as exc:
            # A v1-shaped or own-config document in a merge set is an error,
            # not a skip (#673). Compose refuses a project that includes
            # either, so there is no configuration to grade — reporting the
            # project as PASS at exit 0 asserted a stack was cleared when it
            # was never read. Attributing it to `path` also fixes the second
            # defect in #671: the skip handler named the primary file when the
            # overlay beside it was the unlintable one.
            #
            # A fragment cannot arrive here. `load_document` parses with
            # merging=True, under which `_validate_compose` admits the
            # fragment bucket instead of raising, which is what #671 shipped.
            raise ComposeFileError(
                path,
                f"{exc.reason} Docker Compose refuses a project that includes "
                "it, so there is no merged configuration to lint.",
            ) from exc
        except ComposeError as exc:
            raise ComposeFileError(path, str(exc)) from exc
    if all(not document.data for document in documents):
        # Compose 5.5.0 accepts an empty file anywhere in the set, the first
        # included, as long as another supplies the project; only a set with
        # nothing in it is refused ("empty compose file").
        raise ComposeFileError(paths[0], "Not a valid Compose file: file is empty")
    merged = merge_documents(documents)
    try:
        _refuse_bodiless_services(merged.data)
    except ComposeError as exc:
        raise ComposeFileError(paths[0], str(exc)) from exc
    if "services" not in merged.data and "jobs" not in merged.data:
        # No document contributed services, so the merged result has none to
        # lint. v1-shaped and own-config documents never reach here: they
        # raise from :func:`load_document` above.
        #
        # Deliberately a bare ComposeNotApplicableError, not
        # ComposeFragmentError: this is a condition of the merged *set*
        # (no document contributed services), not a classification of any
        # one file, so naming the fragment bucket would misdescribe it.
        raise ComposeNotApplicableError(
            "Skipped: merged configuration has no 'services:' key "
            "(every selected file appears to be a Compose fragment), so "
            "there are no services to lint."
        )
    return merged


def merge_patched(
    patched: str, base_path: str | Path, overlays: list[str], *, use_env: bool = True
) -> tuple[dict[str, Any], dict[str, int]]:
    """Re-merge a candidate patch of ``base_path`` with its overlay documents.

    The verification counterpart of :func:`load_merged`. ``fix`` proposes an
    edit to the base file's *text*; the property that has to hold afterwards is
    about the document Compose would run, so the candidate is merged with the
    same overlays before the engine re-runs over it.

    Unlike :func:`load_merged` there is no all-fragment guard on the result.
    Reaching here requires the same set to have passed through
    :func:`load_merged` in the fix path, which raises when nothing contributed
    services — so an all-fragment set cannot get this far unless a fixer
    deleted every service from the patched base, which none does. If that
    ever changes, the guard belongs here too.
    """
    base_dir = Path(base_path).absolute().parent

    def candidate() -> Document:
        data, lines, resets, overrides, _ = _loads_full(
            patched,
            base_dir=base_dir,
            merging=True,
            use_env=use_env,
            project_dir=containment_root(base_dir),
            document_path=Path(base_path).absolute(),
        )
        return Document(
            path=str(base_path),
            data=data,
            lines=lines,
            resets=resets,
            overrides=overrides,
            sources=_carried_sources(lines),
        )

    # A `-f` list may name the base again later (`-f a -f b -f a`), and Compose
    # merges it again. That later copy is the same file the patch rewrites, so
    # it is the candidate too. Read from disk it would put the unpatched text
    # back over the fix and every fix to a repeated base would look undone.
    base_key = os.path.normpath(Path(base_path).absolute())
    merged = merge_documents(
        [
            candidate(),
            *(
                candidate()
                if os.path.normpath(Path(p).absolute()) == base_key
                else load_document(p, use_env=use_env, project_dir=base_dir)
                for p in overlays
            ),
        ]
    )
    return merged.data, merged.lines
