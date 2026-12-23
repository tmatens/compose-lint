"""CL-0005: Ports bound to all interfaces."""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING, Any

from compose_lint._lines import split_lines
from compose_lint._output import inline, quoted
from compose_lint._scalar import as_scalar_text
from compose_lint._yaml_edit import (
    is_anchored_or_merged,
    line_indent,
    sequence_scalar_span,
    value_is_shared,
)
from compose_lint.models import Finding, FixRefusal, RuleMetadata, Severity, TextEdit
from compose_lint.rules import BaseRule, register_rule
from compose_lint.rules._bool import as_bool

if TYPE_CHECKING:
    from collections.abc import Iterator

_CAVEAT = (
    "Binding to 127.0.0.1 drops the port's reachability from other hosts; "
    "intended LAN or remote access breaks — front public exposure with a "
    "reverse proxy and TLS instead."
)

OWASP_REF = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Docker_Security_Cheat_Sheet.html#rule-5a-be-careful-when-mapping-container-"
    "ports-to-the-host-with-firewalls-like-ufw"
)

CIS_REF = (
    "CIS Docker Benchmark 5.14 — Ensure that incoming container traffic "
    "is bound to a specific host interface"
)

# Matches HOST:CONTAINER (with optional non-bracketed IPv4/hostname prefix)
# or HOST:CONTAINER/proto. Bracketed IPv6 prefixes are stripped before this
# pattern is applied — see _check_short_syntax. The host and container slots
# also accept a `${VAR}` substitution so a var-valued host port (e.g.
# `${HOSTPORT}:80`) still has its bind-address slot evaluated rather than
# skipping the whole entry (issue #277 F5). The unbraced `$HOSTPORT` is the
# same reference to Compose, so it is accepted too: without it the entry did
# not parse and `"$HTTP_PORT:80"` was skipped while `"${HTTP_PORT}:80"` fired.
_PORT_PART = (
    r"(?:[\d\-]+(?:/\w+)?|\$\{[^}]+\}(?:/\w+)?|\$[A-Za-z_][A-Za-z0-9_]*(?:/\w+)?)"
)
_PORT_PATTERN = re.compile(
    rf"^(?:(?P<ip>[^:]+):)?(?P<host>{_PORT_PART}):(?P<container>{_PORT_PART})$"
)

_PORT_FIELD = re.compile(rf"^{_PORT_PART}$")


def _split_port_fields(port_str: str) -> list[str]:
    """Split a short-syntax port on the colons outside any ``${...}``.

    A substitution may carry its own colon (``${PORT:?unset}``) and is one
    field, not two.
    """
    fields: list[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(port_str):
        if ch == "{" and i and port_str[i - 1] == "$":
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
        elif ch == ":" and not depth:
            fields.append(port_str[start:i])
            start = i + 1
    fields.append(port_str[start:])
    return fields


def _short_syntax_ip(port_str: str) -> tuple[str | None, bool]:
    """The bind address of a ``[IP:][HOST:]CONTAINER`` port, and whether it parsed.

    Split the way Docker's own parser (go-connections ``splitParts``) splits
    it: the last field is the container port, the one before it the host
    port, and everything before that — colons included — is the address. So
    an unbracketed IPv6 literal (``:::8080:80``) keeps its colons, and an empty
    host port (``0.0.0.0::80``, ``::81``, ``[::]::82``) is the ephemeral
    publish it is rather than a parse failure. ``None`` means no address was
    written; an empty string is an address field left empty, which Compose
    also publishes on every interface.
    """
    fields = _split_port_fields(port_str)
    if len(fields) < 2:
        return None, False
    host, container = fields[-2], fields[-1]
    if not _PORT_FIELD.match(container):
        return None, False
    if host and not _PORT_FIELD.match(host):
        return None, False
    if len(fields) == 2:
        return None, True
    return ":".join(fields[:-2]), True


# A bare short-syntax port with no colon (`"3000"`, `3001`, a `"3000-3005"`
# range, optional `/proto`). Docker still publishes it — `docker compose
# config` normalizes `- "3000"` to a `target` with an ephemeral host port
# bound to all interfaces (0.0.0.0) — so it is the same exposure class this
# rule targets (issue #279 R1). Anchored to reject non-port junk.
_BARE_PORT_PATTERN = re.compile(rf"^{_PORT_PART}$")

# `*` is not an address, so it is matched literally; everything else is
# decided by parsing. A literal set cannot be right here: `::0`,
# `0:0:0:0:0:0:0:0` and `::ffff:0.0.0.0` are all the unspecified address and
# all publish on every interface (verified with `docker compose config`, which
# emits each spelling verbatim for the daemon to resolve).
_WILDCARD_LITERALS = frozenset({"*"})


def _is_wildcard_ip(value: str) -> bool:
    """Return True if the value publishes on all interfaces.

    Tests the *address*, not its spelling: brackets are stripped first
    because the port syntax wraps IPv6 literals in them, and every way of
    writing the all-zeroes address in either family is then the same
    address. An unparseable value is not a wildcard — it is either a
    hostname or junk, and guessing would invent a finding.

    The IPv4-mapped form (``::ffff:0.0.0.0``) is unwrapped here rather than
    left to ``is_unspecified``. Whether that property sees through the
    mapping depends on the interpreter: CPython grew the delegation late
    and backported it unevenly, so on some builds in this project's
    supported range ``ipaddress.ip_address("::ffff:0.0.0.0")`` reports
    ``is_unspecified`` as False. Relying on it made CL-0005 miss a
    published-on-all-interfaces port on those hosts and fire on others —
    the same compose file graded differently by interpreter patch level,
    which is the worst failure mode available to a security linter. Doing
    the unwrap ourselves makes the classification ours on every host.
    """
    if not value:
        return True
    if value in _WILDCARD_LITERALS:
        return True
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if address.is_unspecified:
        return True
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        # Only the mapped address being unspecified counts. ::ffff:127.0.0.1
        # is a loopback bind wearing an IPv6 spelling, not a wildcard.
        if mapped is not None and mapped.is_unspecified:
            return True
    return False


# The bridge driver's default host address for a published port that names
# none (https://docs.docker.com/engine/network/drivers/bridge/#default-host-binding-address).
# Set on a network, it is where `"8080:80"` binds for a container attached to
# that network alone.
_HOST_BINDING_OPT = "com.docker.network.bridge.host_binding_ipv4"


def _binds_loopback_by_default(network: Any) -> bool:
    """Whether a top-level ``networks:`` entry binds published ports to loopback.

    True only when the definition in the file says so on its own: a bridge
    network (an unset ``driver`` is bridge; the option belongs to that driver)
    whose ``driver_opts`` set the host binding address to a literal IPv4
    loopback address. An ``external`` network's options are not in the file,
    and a ``${VAR}`` the parser left as written resolves to an address nobody
    here can know, so neither counts. Nor does an IPv6 loopback value: the
    option is the IPv4 one and that spelling was not measured.
    """
    if not isinstance(network, dict):
        return False
    if "external" in network and as_bool(network["external"]) is not False:
        return False
    driver = network.get("driver")
    if driver is not None and driver != "bridge":
        return False
    driver_opts = network.get("driver_opts")
    if not isinstance(driver_opts, dict):
        return False
    value = driver_opts.get(_HOST_BINDING_OPT)
    if not isinstance(value, str):
        return False
    try:
        return ipaddress.IPv4Address(value).is_loopback
    except ValueError:
        return False


def _attached_networks(service_config: dict[str, Any]) -> list[str] | None:
    """The project networks a service attaches to, or ``None`` if unreadable.

    A service with no ``networks:`` key attaches to ``default``. Both forms of
    the key are read, a list of names and a mapping keyed by name. ``None`` is
    returned for a service that sets ``network_mode:`` (it is on no project
    network) and for a ``networks:`` value that is empty or not one of the two
    forms.
    """
    if "network_mode" in service_config:
        return None
    if "networks" not in service_config:
        return ["default"]
    networks = service_config["networks"]
    if not isinstance(networks, (list, dict)) or not networks:
        return None
    names = list(networks)
    if not all(isinstance(name, str) for name in names):
        return None
    return names


def _default_bind_is_loopback(
    service_name: str,
    service_config: dict[str, Any],
    global_config: dict[str, Any],
) -> bool:
    """Whether a port with no host address on this service binds to loopback.

    Measured on Docker Engine 29.10.2 with Compose 5.5.0, default daemon
    settings: a service on one network that sets ``host_binding_ipv4`` to
    ``127.0.0.1`` publishes ``"8080:80"`` on ``127.0.0.1`` only, with no
    ``[::]`` binding, and the port is unreachable from another host (#1505).

    A service on several networks takes the address from the one that
    supplies its default gateway, which ``gw_priority`` and then the networks'
    real names decide. That is not modelled: every attached network has to
    bind loopback, so the answer is the same whichever one is chosen. A
    service on a loopback-bound network and an ordinary one stays flagged.

    Only a service is answered for. A hook or a job (ADR-040) is a different
    container whose network attachment was not part of the measurement, and
    it shares no identity with an entry under ``services:``.
    """
    services = global_config.get("services")
    if not isinstance(services, dict) or services.get(service_name) is not (
        service_config
    ):
        return False
    attached = _attached_networks(service_config)
    if attached is None:
        return False
    networks = global_config.get("networks")
    if not isinstance(networks, dict):
        return False
    return all(_binds_loopback_by_default(networks.get(name)) for name in attached)


@register_rule
class UnboundPortsRule(BaseRule):
    """Detects port mappings bound to all interfaces."""

    @property
    def metadata(self) -> RuleMetadata:
        return RuleMetadata(
            id="CL-0005",
            name="Ports bound to all interfaces",
            description=(
                "Docker publishes ports by manipulating iptables directly, "
                "bypassing host firewalls like UFW and firewalld. Ports without "
                "a bind address — or bound to a wildcard like 0.0.0.0 or :: — "
                "are accessible on all network interfaces."
            ),
            severity=Severity.MEDIUM,
            references=[OWASP_REF, CIS_REF],
        )

    def check(
        self,
        service_name: str,
        service_config: dict[str, Any],
        global_config: dict[str, Any],
        lines: dict[str, int],
    ) -> Iterator[Finding]:
        ports = service_config.get("ports", [])
        if not isinstance(ports, list):
            return

        # An entry that names no host address takes the network's default,
        # which the network can set to loopback (#1505). An entry that names
        # one, wildcards included, overrides that default and is graded as
        # written.
        loopback_default = _default_bind_is_loopback(
            service_name, service_config, global_config
        )

        for i, port in enumerate(ports):
            if isinstance(port, dict):
                if loopback_default and "host_ip" not in port:
                    continue
                yield from self._check_long_syntax(port, service_name, lines, i)
            else:
                text = as_scalar_text(port)
                if text is None:
                    continue  # a container is not a port spec
                yield from self._check_short_syntax(
                    text, service_name, lines, i, loopback_default
                )

    def _check_short_syntax(
        self,
        port_str: str,
        service_name: str,
        lines: dict[str, int],
        index: int,
        loopback_default: bool = False,
    ) -> Iterator[Finding]:
        # A bare port with no colon is still published: Docker assigns an
        # ephemeral host port bound to all interfaces (issue #279 R1). Fire
        # with an ephemeral-port message; reject non-port junk via the pattern.
        if ":" not in port_str:
            if _BARE_PORT_PATTERN.match(port_str) and not loopback_default:
                yield self._make_finding(
                    port_str, service_name, lines, index, bare=True
                )
            return

        ip, parsed = _short_syntax_ip(port_str)
        if not parsed:
            return

        # Fire when there's no bind address or it's a wildcard form.
        # Any other value (loopback, specific interface IP, hostname) is
        # treated as a real bind.
        if ip is None and loopback_default:
            return
        if ip is None or _is_wildcard_ip(ip):
            # Rebind only the host and container fields: prefixing the whole
            # string would suggest `127.0.0.1:0.0.0.0:8080:80`.
            ports_only = ":".join(_split_port_fields(port_str)[-2:])
            yield self._make_finding(
                port_str, service_name, lines, index, bind=ports_only
            )

    def _check_long_syntax(
        self,
        port_config: dict[str, Any],
        service_name: str,
        lines: dict[str, int],
        index: int,
    ) -> Iterator[Finding]:
        # A `host_ip` that is written but empty, null or not a string is a file
        # Compose refuses outright (`invalid ip address:` / `must be a string`,
        # measured on Compose 5.5), including one an empty `${VAR:-}` produced.
        # No container runs from it, so there is no publish to grade (#913) —
        # the same reasoning CL-0010 applies to `pid: HOST`.
        if "host_ip" in port_config:
            host_ip = port_config["host_ip"]
            if not isinstance(host_ip, str) or not host_ip:
                return
        else:
            host_ip = ""
        if not _is_wildcard_ip(host_ip):
            return

        # The protocol is part of a port's identity: 53/tcp and 53/udp are two
        # publishings, and a DNS service declares both. Omitted from the
        # descriptor, they derived the same `evidence`, so SARIF gave them one
        # fingerprint and Code Scanning showed one alert — the second finding
        # was never displayed at all (#647).
        #
        # Only a non-default protocol is spelled out. `tcp` is Docker's default
        # and the overwhelmingly common case, so suffixing it would re-key every
        # existing port alert for a distinction nobody wrote, and this way the
        # descriptor also matches how the short syntax spells the same port.
        protocol = port_config.get("protocol")
        suffix = (
            f"/{protocol}"
            if isinstance(protocol, str) and protocol.lower() not in ("", "tcp")
            else ""
        )
        if "published" not in port_config:
            # `- target: 80` is the long spelling of `- "80"`: Compose renders
            # both to the same entry, and Docker publishes it on an ephemeral
            # host port on every interface.
            target = port_config.get("target")
            if target is None or isinstance(target, (bool, dict, list)):
                return
            yield self._make_finding(
                f"{target}{suffix}", service_name, lines, index, bare=True
            )
            return

        port_desc = (
            f"{port_config.get('published')}:{port_config.get('target')}{suffix}"
        )
        yield self._make_finding(port_desc, service_name, lines, index)

    def _make_finding(
        self,
        port_str: str,
        service_name: str,
        lines: dict[str, int],
        index: int,
        bare: bool = False,
        bind: str | None = None,
    ) -> Finding:
        if bare:
            message = (
                f"Bare port '{quoted(port_str)}' is published on all interfaces: "
                "Docker assigns a random (ephemeral) host port bound to 0.0.0.0. It "
                "bypasses host firewalls (UFW/firewalld), potentially exposing "
                "this port to the public internet."
            )
            # `127.0.0.1::3000` keeps the ephemeral host port (empty middle
            # field) while pinning the bind address to localhost.
            fix = (
                f"Bind to localhost, keeping an ephemeral host port: "
                f"127.0.0.1::{inline(port_str)}\n"
                "If public access is needed, use a reverse proxy with TLS."
            )
        else:
            message = (
                f"Port '{quoted(port_str)}' is bound to all interfaces. Docker "
                "bypasses host firewalls (UFW/firewalld), potentially exposing "
                "this port to the public internet."
            )
            fix = (
                f"Bind to localhost: 127.0.0.1:{inline(bind or port_str)}\n"
                "If public access is needed, use a reverse proxy with TLS."
            )
        return Finding(
            rule_id="CL-0005",
            severity=Severity.MEDIUM,
            service=service_name,
            evidence=_port_evidence(port_str),
            message=message,
            line=lines.get(f"services.{service_name}.ports[{index}]")
            or lines.get(f"services.{service_name}.ports"),
            fix=fix,
            references=[OWASP_REF, CIS_REF],
        )

    def fix_writes_keys(self) -> frozenset[str]:
        """The host_ip it binds is written inside `ports`."""
        return frozenset({"ports"})

    def fix(
        self,
        finding: Finding,
        data: dict[str, Any],
        lines: dict[str, int],
        text: str,
    ) -> list[TextEdit] | FixRefusal | None:
        """Bind a wildcard or unbound published port to ``127.0.0.1``.

        Short syntax (``- 8080:80``) is edited in the scalar: prepend
        ``127.0.0.1:`` when no host IP is present, or replace a wildcard host IP
        (``0.0.0.0``, ``[::]``, ``*``) with ``127.0.0.1``. Long syntax (a mapping
        with ``published:``) gets a ``host_ip: 127.0.0.1`` key — inserted as a
        sibling when absent, or its wildcard value replaced in place. The edit
        carries a caveat because dropping non-local reachability changes network
        behavior (ADR-014).

        Refuses (returns ``None``) for anchored/merged services, flow-style or
        lone anchor/alias entries, a port line that is not a plain block-sequence
        scalar or mapping, a long-syntax ``host_ip`` whose value is
        empty/null/an alias (ambiguous target), and any scalar or host-IP value
        containing ``$`` interpolation (the resolved host is unknown).
        """
        service = finding.service
        services = data.get("services")
        if not isinstance(services, dict):
            return None
        service_config = services.get(service)
        if not isinstance(service_config, dict):
            return None
        ports = service_config.get("ports")
        if not isinstance(ports, list):
            return None

        item_line = finding.line
        service_line = lines.get(f"services.{service}")
        if item_line is None or service_line is None:
            return None
        source_lines = split_lines(text)
        n = len(source_lines)
        if not (1 <= item_line <= n and 1 <= service_line <= n):
            return None
        if is_anchored_or_merged(source_lines, service_line):
            return None
        # `ports: &p` or `ports: *p`: the list is shared with another service,
        # so an edit to its one physical line changes both, and two findings
        # resolving to that line spliced the same prefix twice.
        ports_line = lines.get(f"services.{service}.ports")
        if ports_line is None or not 1 <= ports_line <= n:
            return None
        if value_is_shared(source_lines[ports_line - 1]):
            return None

        port_config = _port_at_line(ports, lines, service, item_line)
        if isinstance(port_config, dict):
            return _fix_long_syntax(port_config, source_lines, item_line)

        return _fix_short_syntax(source_lines, item_line)


def _port_evidence(port_str: str) -> str:
    """The port as its identity: the protocol case-folded, ``tcp`` left implied.

    Compose renders ``8080:80``, ``8080:80/tcp``, ``8080:80/TCP`` and a long
    entry with ``protocol: tcp`` as the same publishing (measured on 5.5.0),
    and the long syntax already left ``tcp`` unspelled. The short syntax kept
    whatever was written, so rewriting a port's protocol spelling re-keyed its
    alert (ADR-024 §1, #1208). The message still quotes the port as written.
    """
    base, sep, protocol = port_str.rpartition("/")
    if not sep:
        return port_str
    protocol = protocol.strip().lower()
    return base if protocol == "tcp" else f"{base}/{protocol}"


def _port_at_line(
    ports: list[Any],
    lines: dict[str, int],
    service: str,
    item_line: int,
) -> Any:
    """Return the parsed port entry whose sequence line is ``item_line``.

    Matches the finding's line against the recorded ``ports[i]`` line so the
    fixer can tell a long-syntax mapping from a short-syntax scalar without
    re-parsing. Returns ``None`` when no entry maps to that line.
    """
    for index in range(len(ports)):
        if lines.get(f"services.{service}.ports[{index}]") == item_line:
            return ports[index]
    return None


def _fix_short_syntax(source_lines: list[str], item_line: int) -> list[TextEdit] | None:
    """Edit a short-syntax (string) port scalar to bind ``127.0.0.1``."""
    parsed = sequence_scalar_span(source_lines[item_line - 1])
    if parsed is None:
        return None
    scalar, scalar_col = parsed
    if "$" in scalar:
        return None  # variable interpolation: the resolved host is unknown

    span = _host_ip_span(scalar)
    if span is None:
        return None
    repl_start, repl_end, replacement = span
    return [
        TextEdit(
            item_line,
            scalar_col + repl_start,
            item_line,
            scalar_col + repl_end,
            replacement,
            caveat=_CAVEAT,
        )
    ]


def _fix_long_syntax(
    port_config: dict[str, Any],
    source_lines: list[str],
    item_line: int,
) -> list[TextEdit] | FixRefusal | None:
    """Add or correct ``host_ip`` on a long-syntax port mapping.

    ``item_line`` is the mapping's first-key line (the one carrying the ``-``).
    When ``host_ip`` is absent, insert ``host_ip: 127.0.0.1`` as a sibling key;
    when it holds a non-empty wildcard string, replace that value in place. Any
    other state (empty/null/alias value, flow style, lone anchor) is refused.
    """
    dash = _long_syntax_dash(source_lines[item_line - 1])
    if dash is None:
        return None  # flow style, anchor/alias entry, or a dashless mapping start
    dash_col, key_col = dash

    if _value_continues(source_lines, item_line, key_col):
        # The first key's value wraps onto the next line (a folded plain or
        # quoted scalar, or a block scalar). A key inserted after the dash line
        # would land between the value and its continuation, and Compose then
        # reads the continuation as part of the inserted key's value.
        return FixRefusal(
            "the entry's first value continues onto the next line, so an "
            "inserted host_ip: would split it"
        )

    if "host_ip" not in port_config:
        edit = _insert_host_ip(source_lines, item_line, key_col)
        return [edit] if edit is not None else None

    host_ip = port_config.get("host_ip")
    if isinstance(host_ip, str) and host_ip and _is_wildcard_ip(host_ip):
        edit = _replace_host_ip(source_lines, item_line, dash_col)
        return [edit] if edit is not None else None
    return None  # empty/null/alias host_ip: ambiguous, refuse


def _value_continues(source_lines: list[str], item_line: int, key_col: int) -> bool:
    """True if the value on the ``- key: value`` line carries onto the next line.

    A sibling key sits exactly at ``key_col``; only a continuation of the first
    key's value is indented deeper. A full-line comment is not one: a ``#``
    ends a plain scalar, so it cannot be the value's next line.
    """
    for raw in source_lines[item_line:]:
        if not raw.strip():
            continue
        if raw.lstrip().startswith("#"):
            return False
        return line_indent(raw) > key_col
    return False


def _long_syntax_dash(raw_line: str) -> tuple[int, int] | None:
    """Return ``(dash_col, key_col)`` (0-indexed) for a ``- key: ...`` entry.

    ``dash_col`` is the column of the ``-``; ``key_col`` is the column of the
    first mapping key after it (the indent shared by sibling keys). Returns
    ``None`` for flow style (``- {``/``- [``), a lone anchor/alias (``- &``/
    ``- *``), or any line that is not a block-sequence mapping entry.
    """
    line = raw_line.rstrip("\n")
    dash = len(line) - len(line.lstrip(" "))
    if dash >= len(line) or line[dash] != "-":
        return None
    idx = dash + 1
    if idx >= len(line) or line[idx] != " ":
        return None  # need whitespace after the dash
    while idx < len(line) and line[idx] == " ":
        idx += 1
    if idx >= len(line) or line[idx] in ("{", "[", "&", "*"):
        return None  # flow collection or anchor/alias: not a plain mapping
    return dash, idx


def _insert_host_ip(
    source_lines: list[str],
    item_line: int,
    key_col: int,
) -> TextEdit | None:
    """Return an edit inserting ``host_ip: 127.0.0.1`` as a sibling key.

    The new line is placed right after ``item_line`` at ``key_col`` indentation
    (every long-syntax port field is an inline scalar, so the first line never
    opens a nested block). The file's line ending is preserved; a file whose
    final line has no terminator gets one before the inserted key.
    """
    raw = source_lines[item_line - 1]
    ending = "\r\n" if raw.endswith("\r\n") else "\n"
    new_line = " " * key_col + "host_ip: 127.0.0.1"
    if raw.endswith("\n"):
        return TextEdit(
            item_line + 1, 1, item_line + 1, 1, new_line + ending, caveat=_CAVEAT
        )
    end_col = len(raw) + 1
    return TextEdit(
        item_line, end_col, item_line, end_col, ending + new_line, caveat=_CAVEAT
    )


_HOST_IP_KEY = re.compile(
    r"^[ \t]*(?:-[ \t]+)?host_ip[ \t]*:(?P<sp>[ \t]*)(?P<val>.*)$"
)


def _replace_host_ip(
    source_lines: list[str],
    item_line: int,
    dash_col: int,
) -> TextEdit | None:
    """Return an edit replacing a wildcard ``host_ip`` value with ``127.0.0.1``.

    Scans the mapping's lines (``item_line`` plus every line indented deeper than
    the ``-``) for the ``host_ip:`` key, then replaces its value, keeping any
    surrounding quotes and trailing comment. Returns ``None`` if the key cannot
    be located as a plain wildcard scalar.
    """
    last = item_line
    for idx in range(item_line, len(source_lines)):
        line = source_lines[idx]
        if line.strip() == "":
            continue
        if line_indent(line) > dash_col:
            last = idx + 1
        else:
            break
    for line_no in range(item_line, last + 1):
        edit = _host_ip_value_edit(source_lines[line_no - 1], line_no)
        if edit is not None:
            return edit
    return None


def _host_ip_value_edit(raw_line: str, line_no: int) -> TextEdit | None:
    """Return an edit retargeting a wildcard ``host_ip:`` value on one line.

    Recognises both the dash-bearing first key (``- host_ip: 0.0.0.0``) and a
    sibling (``  host_ip: "::"``). Replaces only the wildcard value — inside the
    quotes when quoted — and leaves indentation, quoting, and any trailing
    comment intact. Returns ``None`` when the line is not a wildcard ``host_ip``.
    """
    line = raw_line.rstrip("\n")
    match = _HOST_IP_KEY.match(line)
    if match is None:
        return None
    val = match.group("val")
    if not val.strip() or "$" in val:
        return None  # empty/null or interpolated: ambiguous target
    val_col = match.start("val") + 1  # 1-indexed column of the value's first char
    if val[0] in ("'", '"'):
        quote = val[0]
        close = val.find(quote, 1)
        if close == -1 or not _is_wildcard_ip(val[1:close]):
            return None
        return TextEdit(
            line_no, val_col + 1, line_no, val_col + close, "127.0.0.1", caveat=_CAVEAT
        )
    token = val.split()[0]
    if not _is_wildcard_ip(token):
        return None
    return TextEdit(
        line_no, val_col, line_no, val_col + len(token), "127.0.0.1", caveat=_CAVEAT
    )


def _host_ip_span(scalar: str) -> tuple[int, int, str] | None:
    """Return ``(start, end, replacement)`` for the host-IP edit within ``scalar``.

    A zero-width ``(0, 0, "127.0.0.1:")`` prepends a bind address when none is
    present; ``(0, len, "127.0.0.1")`` replaces a wildcard one. Returns ``None``
    when the scalar is not a short-syntax port or already binds a real interface.
    """
    if scalar.startswith("["):
        bracket = scalar.find("]:")
        if bracket == -1 or not _is_wildcard_ip(scalar[: bracket + 1]):
            return None
        return 0, bracket + 1, "127.0.0.1"
    match = _PORT_PATTERN.match(scalar)
    if not match:
        return None
    ip = match.group("ip")
    if ip is None:
        return 0, 0, "127.0.0.1:"
    if _is_wildcard_ip(ip):
        return 0, len(ip), "127.0.0.1"
    return None  # already bound to a specific interface
