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
    assert result["of_demand"]["repositories"] == 2
    assert result["of_demand"]["largest_repository_share"] == 2 / 3


def test_concentration_is_reported_for_demand_and_overlay_separately() -> None:
    files = {f"h{n}": BRIDGE for n in range(1, 6)}
    index = _index(
        h1=("longtail", "o/one"),
        h2=("popular", "o/two"),
        h3=("overlay", "o/big"),
        h4=("overlay", "o/big"),
        h5=("overlay", "o/big"),
    )
    findings = {"h1": {"a": {"CL-0002"}}, "h3": {"a": {"CL-0005"}}}
    result = demand.count(demand.FORMS["network-mode-bridge"], files, index, findings)
    assert result["of_demand"] == {
        "repositories": 2,
        "largest_repository_share": 0.5,
        "carried_rules": {"CL-0002": 1},
    }
    assert result["of_overlay"] == {
        "repositories": 1,
        "largest_repository_share": 1.0,
        "carried_rules": {"CL-0005": 1},
    }


def test_a_file_in_an_unknown_tier_or_missing_from_the_index_is_reported() -> None:
    files = {"h1": BRIDGE, "h2": BRIDGE, "h3": BRIDGE}
    index = _index(h1=("popular", "o/one"), h2=("unknown", "o/two"))
    result = demand.count(demand.FORMS["network-mode-bridge"], files, index, {})
    assert result["demand"] == 1
    assert result["other_tiers"] == 2
    assert result["services_by_tier"]["unknown"] == 2
    assert result["of_demand"]["repositories"] == 1


def test_a_form_that_raises_on_one_file_does_not_end_the_count() -> None:
    def brittle(service: dict[str, Any], _doc: dict[str, Any]) -> bool:
        return "x" in service["image"]

    files = {
        "h1": "services:\n  a:\n    image: 5\n",
        "h2": "services:\n  a:\n    image: x\n",
    }
    index = _index(h1=("popular", "o/one"), h2=("popular", "o/two"))
    result = demand.count(brittle, files, index, {})
    assert result["demand"] == 1
    assert result["form_errors"] == 1


def test_tier_sets_agree_with_the_corpus_runner() -> None:
    text = (SCRIPT.parent / "run.py").read_text()
    for tier in (demand.OVERLAY_TIER, *demand.NEVER_COUNTED):
        assert (
            f'"{tier}"' in text.split("EXCLUDED_FROM_PREVALENCE = ")[1].split("\n")[0]
        )


def test_carried_rules_are_read_per_service_not_per_file() -> None:
    findings = {"h1": {"a": {"CL-0002"}, "b": {"CL-0001"}}}
    result = demand.count(
        demand.FORMS["network-mode-bridge"],
        {"h1": BRIDGE},
        _index(h1=("longtail", "o/one")),
        findings,
    )
    assert result["of_demand"]["carried_rules"] == {"CL-0002": 1}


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


def test_docker_api_port_matches_the_port_alone() -> None:
    assert _one("docker-api-port", {"ports": ["2375:2375"]})
    assert _one("docker-api-port", {"ports": [{"target": 2375, "published": 9000}]})
    assert not _one("docker-api-port", {"ports": ["2376:2376"]})
    assert not _one("docker-api-port", {"environment": {"DOCKER_TLS_CERTDIR": ""}})


def test_dind_tls_off_matches_the_variable_and_a_dockerd_command_line() -> None:
    assert _one("dind-tls-off", {"environment": {"DOCKER_TLS_CERTDIR": ""}})
    assert _one("dind-tls-off", {"environment": ["DOCKER_TLS_CERTDIR="]})
    assert _one("dind-tls-off", {"command": "dockerd -H tcp://0.0.0.0:2375"})
    assert _one("dind-tls-off", {"command": ["dockerd", "--host=tcp://0.0.0.0:2375"]})
    assert _one(
        "dind-tls-off", {"entrypoint": ["/usr/local/bin/dockerd", "--tls=false"]}
    )
    assert not _one("dind-tls-off", {"environment": {"DOCKER_TLS_CERTDIR": "/certs"}})
    assert not _one("dind-tls-off", {"ports": ["2375:2375"]})
    assert not _one(
        "dind-tls-off",
        {"command": "dockerd -H tcp://0.0.0.0:2376 --tlsverify --tlscacert /ca.pem"},
    )
    assert not _one("dind-tls-off", {"command": "dockerd -H unix:///run/docker.sock"})


def test_dind_tls_off_needs_dockerd_named_on_the_command_line() -> None:
    # Other programs and Docker clients take a tcp:// argument too.
    assert not _one("dind-tls-off", {"command": "dockerize -wait tcp://db:5432"})
    assert not _one("dind-tls-off", {"command": "docker -H tcp://dind:2375 ps"})
    assert not _one("dind-tls-off", {"command": ["--tls=false"]})
    assert not _one("dind-tls-off", {"command": 'dockerize "unterminated'})


def test_dbus_bind_matches_socket_and_directory_but_not_a_sibling() -> None:
    sock = "/run/dbus/system_bus_socket"
    assert _one("dbus-bind", {"volumes": [f"{sock}:{sock}:ro"]})
    assert _one("dbus-bind", {"volumes": [{"type": "bind", "source": "/var/run/dbus"}]})
    assert not _one("dbus-bind", {"volumes": ["/run/dbus-proxy:/x"]})


def test_host_binding_needs_a_bare_port_on_a_network_that_binds_loopback() -> None:
    key = "com.docker.network.bridge.host_binding_ipv4"
    opt = {"driver_opts": {key: "127.0.0.1"}}
    lan = {"driver_opts": {key: "192.168.1.10"}}
    form = "host-binding-loopback"
    assert _one(form, {"ports": ["80:80"]}, {"networks": {"default": opt}})
    assert _one(form, {"ports": [80]}, {"networks": {"default": opt}})
    assert _one(form, {"ports": [{"target": 80}]}, {"networks": {"default": opt}})
    assert _one(
        form,
        {"ports": ["80:80"], "networks": ["lo"]},
        {"networks": {"lo": opt, "plain": {}}},
    )
    assert not _one(
        form,
        {"ports": ["80:80"], "networks": ["plain"]},
        {"networks": {"lo": opt, "plain": {}}},
    )
    assert not _one(form, {"image": "x"}, {"networks": {"default": opt}})
    assert not _one(form, {"ports": ["80:80"]}, {"networks": {"default": lan}})
    assert not _one(form, {"ports": ["0.0.0.0:80:80"]}, {"networks": {"default": opt}})
    assert not _one(
        form,
        {"ports": [{"target": 80, "host_ip": "0.0.0.0"}]},
        {"networks": {"default": opt}},
    )


def test_host_binding_reads_odd_values_without_raising() -> None:
    form = "host-binding-loopback"
    assert not _one(
        form, {"ports": ["80"]}, {"networks": {"default": {"driver_opts": 5}}}
    )
    assert not _one(form, {"ports": ["80"], "networks": 5}, {"networks": {}})
    assert not _one(form, {"ports": ["80"]}, {"networks": 5})
    assert not _one(form, {"ports": [None, ["x"]]}, {"networks": {}})


def test_a_tls_certdir_passed_through_from_the_host_is_not_counted() -> None:
    assert _one("dind-tls-off", {"environment": {"DOCKER_TLS_CERTDIR": ""}})
    assert _one("dind-tls-off", {"environment": ["DOCKER_TLS_CERTDIR="]})
    assert not _one("dind-tls-off", {"environment": {"DOCKER_TLS_CERTDIR": None}})
    assert not _one("dind-tls-off", {"environment": ["DOCKER_TLS_CERTDIR"]})


def test_build_forms() -> None:
    assert _one("build-network-host", {"build": {"network": "host"}})
    assert _one(
        "build-context-remote", {"build": {"context": "https://github.com/o/r.git"}}
    )
    assert not _one("build-context-remote", {"build": {"context": "./app"}})
    assert _one("dockerfile-inline", {"build": {"dockerfile_inline": "FROM alpine"}})
