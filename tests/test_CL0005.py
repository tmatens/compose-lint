"""Tests for CL-0005: Ports bound to all interfaces."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from compose_lint.fix import apply_edits
from compose_lint.models import Finding, FixRefusal, Severity
from compose_lint.parser import load_compose, loads
from compose_lint.rules.CL0005_unbound_ports import UnboundPortsRule

if TYPE_CHECKING:
    from compose_lint.models import TextEdit

FIXTURES = Path(__file__).parent / "compose_files"


class TestUnboundPortsRule:
    """Tests for unbound port detection."""

    def setup_method(self) -> None:
        self.rule = UnboundPortsRule()

    def _check(self, service_name: str) -> list:
        data, lines = load_compose(FIXTURES / "insecure_ports.yml")
        return list(
            self.rule.check(service_name, data["services"][service_name], data, lines)
        )

    def test_detects_unbound_short_syntax(self) -> None:
        findings = self._check("unbound_short")
        assert len(findings) == 2
        assert all(f.rule_id == "CL-0005" for f in findings)

    def test_detects_sexagesimal_port(self) -> None:
        # `22:22` parsed as the base-60 int 1342 under YAML 1.1, so the colon
        # vanished and the rule found no host mapping (#277 F1). With the parser
        # fixed the port is a string again and the unbound mapping is detected.
        data, lines = loads(
            "services:\n  ssh:\n    image: nginx\n    ports:\n      - 22:22\n"
        )
        findings = list(self.rule.check("ssh", data["services"]["ssh"], data, lines))
        assert len(findings) == 1
        assert findings[0].rule_id == "CL-0005"

    def test_detects_var_host_port_unbound(self) -> None:
        # A `${VAR}`-valued host port failed the port regex, so the whole entry
        # was skipped and the missing bind address went undetected (#277 F5).
        data, lines = loads(
            "services:\n  a:\n    image: nginx\n    ports:\n      - ${HOSTPORT}:80\n"
        )
        findings = list(self.rule.check("a", data["services"]["a"], data, lines))
        assert len(findings) == 1
        assert findings[0].rule_id == "CL-0005"

    def test_var_host_port_with_loopback_bind_no_findings(self) -> None:
        # A real bind address still suppresses the finding even with a var port.
        data, lines = loads(
            "services:\n"
            "  a:\n"
            "    image: nginx\n"
            "    ports:\n"
            "      - 127.0.0.1:${HOSTPORT}:80\n"
        )
        findings = list(self.rule.check("a", data["services"]["a"], data, lines))
        assert findings == []

    def test_bound_short_syntax_no_findings(self) -> None:
        findings = self._check("bound_short")
        assert len(findings) == 0

    def test_detects_unbound_long_syntax(self) -> None:
        findings = self._check("unbound_long")
        assert len(findings) == 1

    def test_bound_long_syntax_no_findings(self) -> None:
        findings = self._check("bound_long")
        assert len(findings) == 0

    def test_bare_port_fires_as_ephemeral(self) -> None:
        # A bare short-syntax port (`"80"`) is still published: Docker assigns
        # an ephemeral host port bound to all interfaces (issue #279 R1).
        findings = self._check("bare_port")
        assert len(findings) == 1
        assert findings[0].rule_id == "CL-0005"
        assert "ephemeral" in findings[0].message
        # Guidance keeps the ephemeral host port while binding to localhost.
        assert "127.0.0.1::80" in (findings[0].fix or "")

    def test_port_range(self) -> None:
        findings = self._check("port_range")
        assert len(findings) == 1

    def test_no_ports_no_findings(self) -> None:
        findings = self._check("no_ports")
        assert len(findings) == 0

    def test_has_fix_guidance(self) -> None:
        findings = self._check("unbound_short")
        assert findings[0].fix is not None
        assert "127.0.0.1" in findings[0].fix

    def test_has_references(self) -> None:
        assert len(self.rule.metadata.references) > 0
        assert "owasp" in self.rule.metadata.references[0].lower()

    def test_detects_ipv6_wildcard_short(self) -> None:
        findings = self._check("ipv6_wildcard_short")
        assert len(findings) == 1
        assert "[::]:8080:80" in findings[0].message

    def test_ipv6_loopback_short_no_findings(self) -> None:
        findings = self._check("ipv6_loopback_short")
        assert len(findings) == 0

    def test_detects_ipv4_wildcard_short(self) -> None:
        findings = self._check("ipv4_wildcard_short")
        assert len(findings) == 1
        assert "0.0.0.0:8080:80" in findings[0].message

    def test_detects_long_ipv6_wildcard(self) -> None:
        findings = self._check("long_ipv6_wildcard")
        assert len(findings) == 1

    def test_detects_long_ipv4_wildcard(self) -> None:
        findings = self._check("long_ipv4_wildcard")
        assert len(findings) == 1

    def test_long_ipv6_loopback_no_findings(self) -> None:
        findings = self._check("long_ipv6_loopback")
        assert len(findings) == 0


class TestUnboundPortsFix:
    """Tests for the CL-0005 in-scalar bind fix (ADR-014)."""

    def setup_method(self) -> None:
        self.rule = UnboundPortsRule()

    def _fix(
        self, tmp_path: Path, content: str, service: str = "web"
    ) -> list[TextEdit] | None:
        path = tmp_path / "docker-compose.yml"
        path.write_text(content)
        data, lines = load_compose(path)
        findings = list(
            self.rule.check(service, data["services"][service], data, lines)
        )
        assert findings, "expected CL-0005 to fire"
        result = self.rule.fix(findings[0], data, lines, content)
        # These tests exercise edits and plain refusals; a reasoned refusal
        # is asserted through `fix` in test_fix_apply_refusals.py.
        assert not isinstance(result, FixRefusal)
        return result

    def test_prepends_when_no_bind_address(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 8080:80\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            "services:\n  web:\n    ports:\n      - 127.0.0.1:8080:80\n"
        )

    def test_replaces_ipv4_wildcard(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 0.0.0.0:8080:80\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            "services:\n  web:\n    ports:\n      - 127.0.0.1:8080:80\n"
        )

    def test_replaces_ipv6_wildcard(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - '[::]:8080:80'\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            "services:\n  web:\n    ports:\n      - '127.0.0.1:8080:80'\n"
        )

    def test_preserves_protocol_suffix(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 0.0.0.0:53:53/udp\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert "127.0.0.1:53:53/udp" in apply_edits(content, edits)

    def test_quoted_scalar_edited_inside_quotes(self, tmp_path: Path) -> None:
        content = 'services:\n  web:\n    ports:\n      - "8080:80"\n'
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            'services:\n  web:\n    ports:\n      - "127.0.0.1:8080:80"\n'
        )

    def test_preserves_trailing_comment(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 8080:80  # public\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        result = apply_edits(content, edits)
        assert "127.0.0.1:8080:80" in result
        assert "# public" in result

    def test_edit_carries_caveat(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 8080:80\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert edits[0].caveat is not None
        assert "127.0.0.1" in edits[0].caveat

    def test_fix_resolves_finding_and_is_idempotent(self, tmp_path: Path) -> None:
        content = "services:\n  web:\n    ports:\n      - 0.0.0.0:8080:80\n"
        edits = self._fix(tmp_path, content)
        assert edits is not None
        fixed = tmp_path / "fixed.yml"
        fixed.write_text(apply_edits(content, edits))
        data, lines = load_compose(fixed)
        findings = list(self.rule.check("web", data["services"]["web"], data, lines))
        assert findings == []

    def test_only_targeted_port_is_edited(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - 127.0.0.1:5432:5432\n"
            "      - 8080:80\n"
        )
        # The first port is already bound, so only the second fires and is fixed.
        path = tmp_path / "docker-compose.yml"
        path.write_text(content)
        data, lines = load_compose(path)
        findings = list(self.rule.check("web", data["services"]["web"], data, lines))
        assert len(findings) == 1
        edits = self.rule.fix(findings[0], data, lines, content)
        assert isinstance(edits, list)
        assert apply_edits(content, edits) == (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - 127.0.0.1:5432:5432\n"
            "      - 127.0.0.1:8080:80\n"
        )

    def test_refuses_variable_interpolation(self, tmp_path: Path) -> None:
        # The check's numeric host:container regex never matches a $-bearing
        # port, so no finding fires through it. Exercise the fixer's
        # interpolation guard directly with a hand-built finding.
        content = "services:\n  web:\n    ports:\n      - ${HOST_IP}:8080:80\n"
        path = tmp_path / "docker-compose.yml"
        path.write_text(content)
        data, lines = load_compose(path)
        line = lines.get("services.web.ports[0]")
        assert line is not None
        finding = Finding(
            rule_id="CL-0005",
            severity=Severity.HIGH,
            service="web",
            message="unbound",
            line=line,
        )
        assert self.rule.fix(finding, data, lines, content) is None

    def test_refuses_bare_port(self, tmp_path: Path) -> None:
        # A bare port fires (issue #279 R1), but the in-scalar fixer only
        # rewrites a host:container scalar; it can't synthesize the
        # ephemeral-localhost (`127.0.0.1::3000`) form, so it refuses (ADR-014).
        content = 'services:\n  web:\n    ports:\n      - "3000"\n'
        edits = self._fix(tmp_path, content)
        assert edits is None

    def test_long_syntax_inserts_host_ip_when_absent(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        host_ip: 127.0.0.1\n"
            "        published: 8080\n"
        )

    def test_long_syntax_insert_carries_caveat(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert edits[0].caveat is not None
        assert "127.0.0.1" in edits[0].caveat

    def test_long_syntax_replaces_quoted_ipv4_wildcard(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 443\n"
            "        published: 8443\n"
            '        host_ip: "0.0.0.0"\n'
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert apply_edits(content, edits) == (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 443\n"
            "        published: 8443\n"
            '        host_ip: "127.0.0.1"\n'
        )

    def test_long_syntax_replaces_quoted_ipv6_wildcard(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
            '        host_ip: "::"\n'
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert '        host_ip: "127.0.0.1"\n' in apply_edits(content, edits)

    def test_long_syntax_replaces_unquoted_wildcard(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
            "        host_ip: 0.0.0.0\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert "        host_ip: 127.0.0.1\n" in apply_edits(content, edits)

    def test_long_syntax_host_ip_first_key(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - host_ip: 0.0.0.0\n"
            "        target: 80\n"
            "        published: 8080\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        assert "      - host_ip: 127.0.0.1\n" in apply_edits(content, edits)

    def test_long_syntax_preserves_trailing_comment(self, tmp_path: Path) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
            "        host_ip: 0.0.0.0  # external\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        result = apply_edits(content, edits)
        assert "host_ip: 127.0.0.1  # external" in result

    def test_long_syntax_fix_resolves_finding_and_is_idempotent(
        self, tmp_path: Path
    ) -> None:
        content = (
            "services:\n"
            "  web:\n"
            "    ports:\n"
            "      - target: 80\n"
            "        published: 8080\n"
        )
        edits = self._fix(tmp_path, content)
        assert edits is not None
        patched = apply_edits(content, edits)
        fixed = tmp_path / "fixed.yml"
        fixed.write_text(patched)
        data, lines = load_compose(fixed)
        findings = list(self.rule.check("web", data["services"]["web"], data, lines))
        assert findings == []
        # A second pass produces no further edit.
        if findings:
            assert self.rule.fix(findings[0], data, lines, patched) is None

    def test_long_syntax_refuses_flow_style(self, tmp_path: Path) -> None:
        content = (
            "services:\n  web:\n    ports:\n      - {target: 80, published: 8080}\n"
        )
        assert self._fix(tmp_path, content) is None

    def test_long_syntax_null_host_ip_has_nothing_to_fix(self) -> None:
        # Compose refuses a null `host_ip` ("must be a string"), so CL-0005 no
        # longer fires on it (#913) and there is no finding for the fixer. Its
        # refusal of an empty or null value stays as the backstop.
        from compose_lint.parser import loads

        content = (
            "services:\n  web:\n    ports:\n"
            "      - target: 80\n        published: 8080\n        host_ip:\n"
        )
        data, lines = loads(content)
        assert list(self.rule.check("web", data["services"]["web"], data, lines)) == []

    def test_refuses_anchored_service(self, tmp_path: Path) -> None:
        content = "services:\n  web: &websvc\n    ports:\n      - 8080:80\n"
        assert self._fix(tmp_path, content) is None

    def test_refuses_merge_key_service(self, tmp_path: Path) -> None:
        content = (
            "x-base: &base\n"
            "  image: nginx\n"
            "services:\n"
            "  web:\n"
            "    <<: *base\n"
            "    ports:\n"
            "      - 8080:80\n"
        )
        assert self._fix(tmp_path, content) is None


def _port_findings(ports_yaml: str) -> list:
    from compose_lint.parser import loads as _loads
    from compose_lint.rules.CL0005_unbound_ports import UnboundPortsRule

    data, lines = _loads(
        "services:\n  app:\n    image: nginx\n    ports:\n" + ports_yaml
    )
    return list(UnboundPortsRule().check("app", data["services"]["app"], data, lines))


class TestDockerPortGrammar:
    """Split the way Docker's parser splits: last two colons delimit ports (#890)."""

    def test_unbracketed_ipv6_wildcards_are_flagged(self) -> None:
        for port in (":::8080:80", "0:0:0:0:0:0:0:0:8081:80", "::0:8082:80"):
            assert len(_port_findings(f'      - "{port}"\n')) == 1, port

    def test_wildcard_ephemeral_publishes_are_flagged(self) -> None:
        for port in ("0.0.0.0::80", "::81", "[::]::82", "*::83"):
            findings = _port_findings(f'      - "{port}"\n')
            assert [f.evidence for f in findings] == [port], port

    def test_unbracketed_non_wildcard_ipv6_is_not_flagged(self) -> None:
        for port in ("::1:8080:80", "fe80::1:8080:80", "[::1]:8080:80", "[::1]::80"):
            assert _port_findings(f'      - "{port}"\n') == [], port

    def test_loopback_ephemeral_is_not_flagged(self) -> None:
        assert _port_findings('      - "127.0.0.1::80"\n') == []

    def test_a_substitution_with_a_colon_is_one_field(self) -> None:
        assert len(_port_findings('      - "${PORT:?unset}:80"\n')) == 1
        assert _port_findings('      - "127.0.0.1:${PORT:?unset}:80"\n') == []

    def test_an_unbraced_variable_is_graded_like_a_braced_one(self) -> None:
        """Compose reads `$NAME` and `${NAME}` alike; the unbraced spelling
        did not parse, so `"$HTTP_PORT:80"` was skipped while the braced one
        fired."""
        for port in (
            "$HTTP_PORT:80",
            "${HTTP_PORT}:80",
            "3000:$PORT",
            "$HOST_PORT:$CONTAINER_PORT",
            "$DNS_PORT:53/udp",
            "$PORT",
        ):
            assert len(_port_findings(f'      - "{port}"\n')) == 1, port

    def test_a_bound_unbraced_variable_is_not_flagged(self) -> None:
        for port in ("127.0.0.1:$HTTP_PORT:80", "[::1]:$HTTP_PORT:80"):
            assert _port_findings(f'      - "{port}"\n') == [], port

    def test_non_port_junk_is_still_ignored(self) -> None:
        for port in ("a:b", "0.0.0.0:web:80", "1.2.3.4:80:http"):
            assert _port_findings(f'      - "{port}"\n') == [], port


class TestLongSyntaxTargetOnly:
    """`- target: 80` is the long spelling of `- "80"`; Compose renders both alike."""

    def test_target_only_is_flagged_like_a_bare_port(self) -> None:
        findings = _port_findings("      - target: 80\n")
        assert [f.evidence for f in findings] == ["80"]
        assert "ephemeral" in findings[0].message

    def test_target_only_keeps_a_non_tcp_protocol(self) -> None:
        findings = _port_findings(
            "      - target: 53\n      - target: 53\n        protocol: udp\n"
        )
        assert [f.evidence for f in findings] == ["53", "53/udp"]

    def test_target_only_with_a_wildcard_host_ip_is_flagged(self) -> None:
        assert len(_port_findings("      - target: 80\n        host_ip: '::'\n")) == 1

    def test_target_only_with_a_real_host_ip_is_not_flagged(self) -> None:
        for host_ip in ("127.0.0.1", "192.168.1.10", "'::1'"):
            assert (
                _port_findings(f"      - target: 80\n        host_ip: {host_ip}\n")
                == []
            ), host_ip

    def test_published_with_a_real_host_ip_is_still_not_flagged(self) -> None:
        assert (
            _port_findings(
                "      - target: 80\n"
                "        published: 8080\n"
                "        host_ip: 10.0.0.5\n"
            )
            == []
        )


class TestFixSuggestion:
    def test_the_suggestion_replaces_the_address_rather_than_prefixing_it(
        self,
    ) -> None:
        for port, suggested in (
            ("8080:80", "127.0.0.1:8080:80"),
            ("0.0.0.0:8080:80", "127.0.0.1:8080:80"),
            ("[::]:8080:80", "127.0.0.1:8080:80"),
            (":::8080:80", "127.0.0.1:8080:80"),
            (":443:443", "127.0.0.1:443:443"),
            (":9000", "127.0.0.1::9000"),
            ("::81", "127.0.0.1::81"),
            ("0.0.0.0::80", "127.0.0.1::80"),
        ):
            (finding,) = _port_findings(f'      - "{port}"\n')
            assert finding.fix is not None
            assert f"Bind to localhost: {suggested}\n" in finding.fix, port


class TestHostIpComposeRefuses:
    """A written `host_ip` that is empty, null or not a string (#913).

    Compose refuses each: `invalid ip address:` for "" (also when an empty
    `${VAR:-}` produced it), `must be a string` for null. No container runs from
    the file, so there is no publish to grade.
    """

    @staticmethod
    def _findings(host_ip_line: str) -> list:
        from compose_lint.engine import run_rules
        from compose_lint.parser import loads

        text = (
            "services:\n  web:\n    image: nginx:1.27\n    ports:\n"
            "      - target: 80\n        published: 8080\n" + host_ip_line
        )
        data, lines = loads(text, use_env=False)
        return [f for f in run_rules(data, lines) if f.rule_id == "CL-0005"]

    def test_refused_values_are_not_flagged(self) -> None:
        for line in (
            '        host_ip: ""\n',
            "        host_ip:\n",
            "        host_ip: ${BIND_ADDR:-}\n",
            "        host_ip: 0\n",
        ):
            assert self._findings(line) == [], line

    def test_absent_and_wildcard_host_ip_are_still_flagged(self) -> None:
        for line in ("", '        host_ip: "0.0.0.0"\n', '        host_ip: "::"\n'):
            assert len(self._findings(line)) == 1, line

    def test_loopback_is_not_flagged(self) -> None:
        assert self._findings('        host_ip: "127.0.0.1"\n') == []


_OPT = "com.docker.network.bridge.host_binding_ipv4"


def _engine_findings(text: str) -> list[Finding]:
    from compose_lint.engine import run_rules

    data, lines = loads(text, use_env=False)
    return [f for f in run_rules(data, lines) if f.rule_id == "CL-0005"]


def _on_network(
    network: str, *, service: str = "    networks: [lo]\n", port: str = '"8080:80"'
) -> list[Finding]:
    """CL-0005 on one service publishing ``port``, with ``network`` as `lo`."""
    return _engine_findings(
        "services:\n  web:\n    image: nginx:1.27\n"
        + service
        + f"    ports:\n      - {port}\n"
        + "networks:\n  lo:\n"
        + network
    )


_LOOPBACK = f'    driver_opts:\n      {_OPT}: "127.0.0.1"\n'


class TestHostBindingLoopback:
    """A network's `host_binding_ipv4` decides where an address-less port binds.

    Measured on Docker Engine 29.10.2 with Compose 5.5.0, default daemon
    settings: on a network that sets the option to `127.0.0.1`, `"8080:80"` and
    a long-syntax entry with no `host_ip` bind `127.0.0.1` only, and an
    explicit `0.0.0.0:8080:80` binds `0.0.0.0` (#1505).
    """

    @staticmethod
    def _fixture() -> dict[str, list[Finding]]:
        from compose_lint.engine import run_rules

        data, lines = load_compose(FIXTURES / "ports_host_binding.yml")
        by_service: dict[str, list[Finding]] = {name: [] for name in data["services"]}
        for finding in run_rules(data, lines):
            if finding.rule_id == "CL-0005":
                by_service[finding.service].append(finding)
        return by_service

    def test_fixture_services_are_graded_as_named(self) -> None:
        by_service = self._fixture()
        flagged = {name for name, findings in by_service.items() if findings}
        assert flagged == {
            "flagged_explicit_address",
            "flagged_mixed_networks",
            "flagged_mixed_networks_mapping",
            "flagged_lan_address",
            "flagged_unresolved",
            "flagged_ipv6_loopback",
            "flagged_external",
            "flagged_other_driver",
            "flagged_undefined_network",
            "flagged_default_network",
            "flagged_network_mode",
        }
        assert set(by_service) - flagged == {
            "not_flagged_short",
            "not_flagged_long",
            "not_flagged_every_network",
        }

    def test_explicit_address_overrides_the_network(self) -> None:
        findings = self._fixture()["flagged_explicit_address"]
        assert [f.evidence for f in findings] == [
            "0.0.0.0:8080:80",
            "[::]:8081:81",
            "::82",
            "8083:83",
        ]

    def test_empty_host_port_is_not_an_address(self) -> None:
        # `:9000` is an empty host port with no address field, the same
        # publish as `9000`. `::81` writes the address field and leaves it
        # empty, which was not measured, so it is graded as written.
        assert _on_network(_LOOPBACK, port='":9000"') == []
        assert len(_on_network(_LOOPBACK, port='"::81"')) == 1

    def test_short_bare_and_long_entries_are_not_flagged(self) -> None:
        for port in (
            '"8080:80"',
            "8080:80/udp",
            '"80"',
            "3000-3005",
            "${HOSTPORT}:80",
            "target: 80\n        published: 8080",
            "target: 80",
        ):
            assert _on_network(_LOOPBACK, port=port) == [], port

    def test_mapping_form_of_service_networks(self) -> None:
        service = "    networks:\n      lo:\n        aliases: [web]\n"
        assert _on_network(_LOOPBACK, service=service) == []
        assert _on_network(_LOOPBACK, service="    networks:\n      lo:\n") == []

    def test_any_ipv4_loopback_address_counts(self) -> None:
        for value in ('"127.0.0.1"', "127.0.0.2", "127.255.255.254"):
            network = f"    driver_opts:\n      {_OPT}: {value}\n"
            assert _on_network(network) == [], value

    def test_default_is_resolved_before_the_value_is_read(self) -> None:
        network = f"    driver_opts:\n      {_OPT}: ${{BIND_ADDR:-127.0.0.1}}\n"
        assert _on_network(network) == []
        network = f"    driver_opts:\n      {_OPT}: ${{BIND_ADDR:-0.0.0.0}}\n"
        assert len(_on_network(network)) == 1

    def test_explicit_bridge_driver_and_external_false(self) -> None:
        assert _on_network("    driver: bridge\n" + _LOOPBACK) == []
        assert _on_network("    external: false\n" + _LOOPBACK) == []

    def test_anchored_and_merged_network_definitions(self) -> None:
        text = (
            "x-lo: &lo\n"
            f'  driver_opts:\n    {_OPT}: "127.0.0.1"\n'
            "services:\n"
            "  a:\n    image: nginx:1.27\n    networks: [one]\n"
            "    ports: &ports\n      - 8080:80\n"
            "  b:\n    image: nginx:1.27\n    networks: [two]\n    ports: *ports\n"
            "  c:\n    image: nginx:1.27\n    networks: [plain]\n    ports: *ports\n"
            "networks:\n"
            "  one: *lo\n"
            "  two:\n    <<: *lo\n    name: two\n"
            "  plain: {}\n"
        )
        assert {f.service for f in _engine_findings(text)} == {"c"}

    def test_default_network_carries_the_option(self) -> None:
        text = (
            "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - 8080:80\n"
            "networks:\n  default:\n" + _LOOPBACK
        )
        assert _engine_findings(text) == []

    def test_default_network_without_the_option_is_flagged(self) -> None:
        service = "services:\n  web:\n    image: nginx:1.27\n    ports: [8080:80]\n"
        for networks in (
            "",
            "networks:\n  default: {}\n",
            "networks:\n  default:\n",
            # The option on a network the service is not attached to.
            "networks:\n  lo:\n" + _LOOPBACK,
        ):
            assert len(_engine_findings(service + networks)) == 1, networks

    def test_every_attached_network_must_bind_loopback(self) -> None:
        text = (
            "services:\n  web:\n    image: nginx:1.27\n"
            "    networks: [lo, {second}]\n    ports:\n      - 8080:80\n"
            "networks:\n  lo:\n" + _LOOPBACK + "  other:\n{other}"
        )
        both = text.replace("{second}", "other").replace(
            "{other}", f"    driver_opts:\n      {_OPT}: 127.0.0.2\n"
        )
        assert _engine_findings(both) == []
        # The bind address follows the network that supplies the default
        # gateway, which is not modelled, so the mixed case stays flagged
        # whatever gw_priority or the names say.
        mixed = text.replace("{second}", "other").replace("{other}", "    {}\n")
        assert len(_engine_findings(mixed)) == 1
        prioritised = (
            "services:\n  web:\n    image: nginx:1.27\n"
            "    networks:\n      lo:\n        gw_priority: 1\n      other: {}\n"
            "    ports:\n      - 8080:80\n"
            "networks:\n  lo:\n" + _LOOPBACK + "  other: {}\n"
        )
        assert len(_engine_findings(prioritised)) == 1
        undefined = text.replace("{second}", "missing").replace("{other}", "    {}\n")
        assert len(_engine_findings(undefined)) == 1

    def test_values_that_are_not_a_literal_ipv4_loopback_are_flagged(self) -> None:
        for value in (
            '"192.168.1.10"',
            '"0.0.0.0"',
            "${BIND_ADDR}",
            "${BIND_ADDR:-}",
            '"::1"',
            '"[::1]"',
            '"::ffff:127.0.0.1"',
            "localhost",
            '" 127.0.0.1"',
            '"127.1"',
            # Not a string: an integer, a float, a boolean, null, a sequence.
            "127",
            "127.0",
            "true",
            "",
            "[127.0.0.1]",
        ):
            network = f"    driver_opts:\n      {_OPT}: {value}\n"
            assert len(_on_network(network)) == 1, value

    def test_networks_whose_options_do_not_apply_are_flagged(self) -> None:
        for network in (
            "    {}\n",
            "    driver_opts: {}\n",
            "    driver_opts: [none]\n",
            "    external: true\n" + _LOOPBACK,
            "    external:\n      name: shared\n" + _LOOPBACK,
            "    external: ${EXTERNAL}\n" + _LOOPBACK,
            "    driver: macvlan\n" + _LOOPBACK,
            "    driver: overlay\n" + _LOOPBACK,
            "    driver: ${DRIVER}\n" + _LOOPBACK,
        ):
            assert len(_on_network(network)) == 1, network

    def test_network_mode_services_are_flagged(self) -> None:
        for mode in ("bridge", "host", "none", "service:other"):
            text = (
                "services:\n  web:\n    image: nginx:1.27\n"
                f'    network_mode: "{mode}"\n    ports:\n      - 8080:80\n'
                "networks:\n  default:\n" + _LOOPBACK
            )
            assert len(_engine_findings(text)) == 1, mode

    def test_unreadable_service_networks_are_flagged(self) -> None:
        for service in (
            "    networks: []\n",
            "    networks: {}\n",
            "    networks:\n",
            "    networks: lo\n",
            "    networks: [[lo]]\n",
            "    networks: [1]\n",
        ):
            assert len(_on_network(_LOOPBACK, service=service)) == 1, service

    def test_hook_and_job_units_are_flagged(self) -> None:
        # ADR-040 units are other containers: where they attach was not part
        # of the measurement, so only the service itself is answered for.
        text = (
            "services:\n  web:\n    image: nginx:1.27\n"
            "    ports:\n      - 8080:80\n"
            "    pre_start:\n      - image: busybox:1.38\n"
            "        ports:\n          - 9090:90\n"
            "jobs:\n  migrate:\n    image: busybox:1.38\n"
            "    ports:\n      - 7070:70\n"
            "networks:\n  default:\n" + _LOOPBACK
        )
        assert {f.service for f in _engine_findings(text)} == {
            "web.pre_start[0]",
            "jobs.migrate",
        }

    def test_job_is_not_answered_for_by_a_service_of_its_name(self) -> None:
        rule = UnboundPortsRule()
        data, lines = loads(
            "services:\n  jobs.migrate:\n    image: nginx:1.27\n"
            "jobs:\n  migrate:\n    image: busybox:1.38\n"
            "    ports:\n      - 7070:70\n"
            "networks:\n  default:\n" + _LOOPBACK,
            use_env=False,
        )
        job = data["jobs"]["migrate"]
        assert len(list(rule.check("jobs.migrate", job, data, lines))) == 1

    def test_document_without_a_services_mapping(self) -> None:
        rule = UnboundPortsRule()
        config = {"ports": ["8080:80"]}
        assert len(list(rule.check("web", config, {}, {}))) == 1

    def test_remaining_findings_keep_their_message_and_severity(self) -> None:
        (finding,) = _on_network(_LOOPBACK, port='"0.0.0.0:8080:80"')
        (plain,) = _on_network("    {}\n", port='"0.0.0.0:8080:80"')
        assert finding == plain
        assert finding.severity is Severity.MEDIUM
        assert finding.fix is not None
        assert "Bind to localhost: 127.0.0.1:8080:80\n" in finding.fix

    def test_fix_offers_no_edit_for_an_entry_that_is_not_a_finding(self) -> None:
        from compose_lint.engine import run_rules
        from compose_lint.fix import collect_edits

        text = (
            "services:\n  web:\n    image: nginx:1.27\n    networks: [lo]\n"
            "    ports:\n"
            "      - 8080:80\n"
            "      - 0.0.0.0:8081:81\n"
            "      - target: 82\n        published: 8082\n"
            "networks:\n  lo:\n" + _LOOPBACK
        )
        data, lines = loads(text, use_env=False)
        findings = [f for f in run_rules(data, lines) if f.rule_id == "CL-0005"]
        assert [f.evidence for f in findings] == ["0.0.0.0:8081:81"]
        result = collect_edits(findings, data, lines, text, only={"CL-0005"})
        assert [(e.start_line, e.replacement) for e in result.edits] == [
            (7, "127.0.0.1")
        ]
        fixed = apply_edits(text, result.edits)
        assert "      - 8080:80\n" in fixed
        assert "      - 127.0.0.1:8081:81\n" in fixed
        assert "host_ip" not in fixed
