"""`scripts/corpus/demand.py` counts a form the way ASSURANCE.md defines demand."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "corpus" / "demand.py"
_spec = importlib.util.spec_from_file_location("corpus_demand", SCRIPT)
assert _spec is not None
assert _spec.loader is not None
demand = importlib.util.module_from_spec(_spec)
sys.modules["corpus_demand"] = demand
_spec.loader.exec_module(demand)

BRIDGE = "services:\n  a:\n    network_mode: bridge\n  b:\n    image: x\n"


def _index(**tiers: tuple[str, str]) -> dict[str, dict[str, Any]]:
    return {h: {"tier": tier, "repo": repo} for h, (tier, repo) in tiers.items()}


def test_demand_counts_prevalence_tiers_and_reports_overlay_beside_it() -> None:
    files = {"h1": BRIDGE, "h2": BRIDGE, "h3": BRIDGE, "h4": BRIDGE, "h5": BRIDGE}
    index = _index(
        h1=("longtail", "o/one"),
        h2=("selfhosted", "o/two"),
        h3=("overlay", "o/two"),
        h4=("synthetic", "o/three"),
        h5=("lab", "o/four"),
    )
    result = demand.count(demand.FORMS["network-mode-bridge"], files, index, {})
    assert result["demand"] == 2
    assert result["overlay"] == 1
    assert result["not_counted"] == 2


def test_fixture_and_lab_repositories_are_not_in_the_concentration_figure() -> None:
    files = {"h1": BRIDGE, "h2": BRIDGE, "h3": BRIDGE, "h4": BRIDGE}
    index = _index(
        h1=("longtail", "o/one"),
        h2=("popular", "o/one"),
        h3=("popular", "o/two"),
        h4=("synthetic", "o/fixtures"),
    )
    result = demand.count(demand.FORMS["network-mode-bridge"], files, index, {})
    assert result["repositories"] == 2
    assert result["largest_repository_share"] == 2 / 3


def test_carried_rules_are_read_per_service_not_per_file() -> None:
    findings = {"h1": {"a": {"CL-0002"}, "b": {"CL-0001"}}}
    result = demand.count(
        demand.FORMS["network-mode-bridge"],
        {"h1": BRIDGE},
        _index(h1=("longtail", "o/one")),
        findings,
    )
    assert result["carried_rules"] == {"CL-0002": 1}


def test_unparsable_file_is_counted_not_fatal() -> None:
    result = demand.count(
        demand.FORMS["network-mode-bridge"],
        {"h1": "services: [unclosed", "h2": BRIDGE},
        _index(h1=("longtail", "o/one"), h2=("longtail", "o/two")),
        {},
    )
    assert result["unparsed_files"] == 1
    assert result["demand"] == 1


def _one(form: str, service: dict[str, Any], doc: dict[str, Any] | None = None) -> bool:
    return bool(demand.FORMS[form](service, doc or {}))


def test_build_args_uses_the_cl0020_key_and_literal_tests() -> None:
    assert _one("build-args-credential", {"build": {"args": {"NPM_TOKEN": "abc123"}}})
    assert _one("build-args-credential", {"build": {"args": ["DB_PASSWORD=hunter2"]}})
    assert not _one("build-args-credential", {"build": {"args": {"NPM_TOKEN": "${T}"}}})
    assert not _one("build-args-credential", {"build": {"args": {"VERSION": "1.2"}}})
    assert not _one("build-args-credential", {"build": "."})


def test_docker_api_tcp_matches_the_port_and_the_tls_switch() -> None:
    assert _one("docker-api-tcp", {"ports": ["2375:2375"]})
    assert _one("docker-api-tcp", {"ports": [{"target": 2375, "published": 9000}]})
    assert _one("docker-api-tcp", {"environment": {"DOCKER_TLS_CERTDIR": ""}})
    assert _one("docker-api-tcp", {"environment": ["DOCKER_TLS_CERTDIR="]})
    assert not _one("docker-api-tcp", {"ports": ["2376:2376"]})
    assert not _one("docker-api-tcp", {"environment": {"DOCKER_TLS_CERTDIR": "/certs"}})


def test_dbus_bind_matches_socket_and_directory_but_not_a_sibling() -> None:
    sock = "/run/dbus/system_bus_socket"
    assert _one("dbus-bind", {"volumes": [f"{sock}:{sock}:ro"]})
    assert _one("dbus-bind", {"volumes": [{"type": "bind", "source": "/var/run/dbus"}]})
    assert not _one("dbus-bind", {"volumes": ["/run/dbus-proxy:/x"]})


def test_host_binding_needs_a_published_port_on_a_network_that_sets_it() -> None:
    opt = {"driver_opts": {"com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"}}
    assert _one(
        "host-binding-loopback", {"ports": ["80:80"]}, {"networks": {"default": opt}}
    )
    assert _one(
        "host-binding-loopback",
        {"ports": ["80:80"], "networks": ["lo"]},
        {"networks": {"lo": opt, "plain": {}}},
    )
    assert not _one(
        "host-binding-loopback",
        {"ports": ["80:80"], "networks": ["plain"]},
        {"networks": {"lo": opt, "plain": {}}},
    )
    assert not _one(
        "host-binding-loopback", {"image": "x"}, {"networks": {"default": opt}}
    )


def test_build_forms() -> None:
    assert _one("build-network-host", {"build": {"network": "host"}})
    assert _one(
        "build-context-remote", {"build": {"context": "https://github.com/o/r.git"}}
    )
    assert not _one("build-context-remote", {"build": {"context": "./app"}})
    assert _one("dockerfile-inline", {"build": {"dockerfile_inline": "FROM alpine"}})
