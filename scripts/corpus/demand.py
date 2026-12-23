#!/usr/bin/env python3
"""Count the demand for a form a rule does not grade yet, the same way each time.

`docs/ASSURANCE.md` ("Triage for a newly found gap") decides whether a gap is
built, queued or recorded by its demand: the number of corpus services that
contain the exact form. This script is the one way to produce that number, so
two counts of the same form agree.

For a named form it prints:

- services, files and distinct repositories that contain it, per tier;
- the demand figure (the five prevalence tiers) with the overlay tier beside
  it; `lab` and `synthetic` files are listed but never counted;
- the largest single repository's share, so one catalogue's convention is not
  read as a widespread habit;
- how many of those services already carry each rule's finding in a corpus
  run, as the input to the overshadowing judgement. The run must have been
  made with the compose-lint version under discussion; the script says which
  version made it.

It prints counts, tier names and rule ids only. No file content, repository
name or path from the corpus is printed.

Usage:
  python scripts/corpus/demand.py --list
  python scripts/corpus/demand.py network-mode-bridge
  python scripts/corpus/demand.py dbus-bind --run 20261115T050406Z

A form is a function `(service, document) -> bool` registered in `FORMS`. Add
one beside the issue that proposes the change, and name it in that issue.
Requires the corpus cache (`scripts/corpus/README.md`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from compose_lint.rules import CL0020_credential_env_keys as cl0020

CACHE = Path.home() / ".cache" / "compose-lint-corpus"
PREVALENCE_TIERS = ("canonical", "selfhosted", "collections", "popular", "longtail")
OVERLAY_TIER = "overlay"
NEVER_COUNTED = ("synthetic", "lab")

Form = Callable[[dict[str, Any], dict[str, Any]], bool]
_HOST_BINDING = "com.docker.network.bridge.host_binding_ipv4"
_REMOTE_CONTEXT = re.compile(r"^(https?://|git@|git://|github\.com/)")
_DBUS = re.compile(r"(^|/)(run/dbus(/|$)|system_bus_socket$)")
_API_PORT = re.compile(r"(^|:)2375(/tcp)?$")


def _build(service: dict[str, Any]) -> dict[str, Any]:
    build = service.get("build")
    return build if isinstance(build, dict) else {}


def _pairs(block: Any) -> list[tuple[str, Any]]:
    """Key/value pairs of a mapping or a `KEY=value` list."""
    if isinstance(block, dict):
        return [(str(k), v) for k, v in block.items()]
    if isinstance(block, list):
        return [
            tuple(i.split("=", 1)) for i in block if isinstance(i, str) and "=" in i
        ]  # type: ignore[misc]
    return []


def _bind_sources(service: dict[str, Any]) -> list[str]:
    out = []
    volumes = service.get("volumes")
    for entry in volumes if isinstance(volumes, list) else []:
        source = (
            entry.get("source") if isinstance(entry, dict) else str(entry).split(":")[0]
        )
        if isinstance(source, str):
            out.append(source)
    return out


def _ports(service: dict[str, Any]) -> list[Any]:
    ports = service.get("ports")
    return ports if isinstance(ports, list) else []


def build_args_credential(service: dict[str, Any], _doc: dict[str, Any]) -> bool:
    """A build argument CL-0020's own key and literal tests would flag."""
    for key, value in _pairs(_build(service).get("args")):
        upper = key.upper()
        if (
            cl0020._matches_credential_pattern(upper)
            and not cl0020._is_exempt_key(upper)
            and not cl0020._names_no_credential(upper, value)
            and cl0020._is_literal_credential_value(value)
        ):
            return True
    return False


def docker_api_tcp(service: dict[str, Any], _doc: dict[str, Any]) -> bool:
    """Container port 2375 published, or dind with TLS switched off."""
    for port in _ports(service):
        target = port.get("target") if isinstance(port, dict) else port
        if _API_PORT.search(str(target)):
            return True
    return any(
        key == "DOCKER_TLS_CERTDIR" and value in ("", None)
        for key, value in _pairs(service.get("environment"))
    )


def host_binding_loopback(service: dict[str, Any], doc: dict[str, Any]) -> bool:
    """A published port on a network that sets a default host bind address."""
    if not _ports(service):
        return False
    networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    attached = service.get("networks")
    names = list(attached) if attached else ["default"]
    for name in names:
        net = networks.get(name)
        if isinstance(net, dict) and _HOST_BINDING in (net.get("driver_opts") or {}):
            return True
    return False


FORMS: dict[str, Form] = {
    "network-mode-bridge": lambda s, _d: s.get("network_mode") == "bridge",
    "build-args-credential": build_args_credential,
    "build-network-host": lambda s, _d: _build(s).get("network") == "host",
    "build-context-remote": lambda s, _d: (
        isinstance(_build(s).get("context"), str)
        and bool(_REMOTE_CONTEXT.match(_build(s)["context"]))
    ),
    "dockerfile-inline": lambda s, _d: "dockerfile_inline" in _build(s),
    "dbus-bind": lambda s, _d: any(_DBUS.search(src) for src in _bind_sources(s)),
    "docker-api-tcp": docker_api_tcp,
    "host-binding-loopback": host_binding_loopback,
}


def count(
    form: Form,
    files: dict[str, str],
    index: dict[str, dict[str, Any]],
    findings: dict[str, dict[str, set[str]]],
) -> dict[str, Any]:
    """Count `form` over `files` (content hash -> text).

    `index` maps a content hash to its `tier` and `repo`; `findings` maps a
    content hash to `{service: {rule ids}}` from a corpus run.
    """
    services: Counter[str] = Counter()
    file_hits: Counter[str] = Counter()
    repos: Counter[str] = Counter()
    carried: Counter[str] = Counter()
    unparsed = 0
    for content_hash, text in files.items():
        meta = index.get(content_hash, {})
        tier = str(meta.get("tier"))
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            unparsed += 1
            continue
        block = doc.get("services") if isinstance(doc, dict) else None
        hit = [
            name
            for name, svc in (block.items() if isinstance(block, dict) else [])
            if isinstance(svc, dict) and form(svc, doc)
        ]
        if not hit:
            continue
        services[tier] += len(hit)
        file_hits[tier] += 1
        if tier in PREVALENCE_TIERS or tier == OVERLAY_TIER:
            repos[str(meta.get("repo"))] += len(hit)
            for name in hit:
                for rule in findings.get(content_hash, {}).get(str(name), ()):
                    carried[rule] += 1
    counted = sum(repos.values())
    return {
        "services_by_tier": dict(services),
        "files_by_tier": dict(file_hits),
        "demand": sum(services[t] for t in PREVALENCE_TIERS),
        "overlay": services[OVERLAY_TIER],
        "not_counted": sum(services[t] for t in NEVER_COUNTED),
        "repositories": len(repos),
        "largest_repository_share": (max(repos.values()) / counted) if counted else 0.0,
        "carried_rules": dict(carried),
        "unparsed_files": unparsed,
    }


def _load_run(run: str) -> tuple[str, dict[str, dict[str, set[str]]]]:
    runs = CACHE / "runs"
    run_dir = runs / (
        sorted(p.name for p in runs.iterdir())[-1] if run == "latest" else run
    )
    version = json.loads((run_dir / "meta.json").read_text())["compose_lint_version"]
    findings: dict[str, dict[str, set[str]]] = {}
    with (run_dir / "results.jsonl").open() as handle:
        for line in handle:
            row = json.loads(line)
            per_service = findings.setdefault(row["content_hash"], {})
            for finding in (row.get("lint") or {}).get("findings", []):
                if not finding.get("suppressed"):
                    per_service.setdefault(finding["service"], set()).add(
                        finding["rule_id"]
                    )
    return f"{run_dir.name} (compose-lint {version})", findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("form", nargs="?", choices=sorted(FORMS))
    parser.add_argument("--list", action="store_true", help="list the registered forms")
    parser.add_argument(
        "--run", default="latest", help="corpus run to read findings from"
    )
    args = parser.parse_args(argv)
    if args.list or not args.form:
        print("\n".join(sorted(FORMS)))
        return 0
    index = {}
    with (CACHE / "index.jsonl").open() as handle:
        for line in handle:
            row = json.loads(line)
            index[row["content_hash"]] = row
    files = {
        path.stem: path.read_text(errors="replace")
        for path in sorted((CACHE / "files").glob("*.yml"))
    }
    run_label, findings = _load_run(args.run)
    result = count(FORMS[args.form], files, index, findings)
    print(f"form: {args.form}")
    print(f"findings read from run: {run_label}")
    print(f"demand (prevalence tiers): {result['demand']} services")
    print(f"overlay tier, beside it:   {result['overlay']} services")
    print(f"not counted (synthetic, lab): {result['not_counted']} services")
    print(
        f"repositories: {result['repositories']}, largest holds "
        f"{result['largest_repository_share']:.0%} of the counted services"
    )
    print("by tier (services / files):")
    for tier in (*PREVALENCE_TIERS, OVERLAY_TIER, *NEVER_COUNTED):
        print(
            f"  {tier:<12} {result['services_by_tier'].get(tier, 0):>5} / "
            f"{result['files_by_tier'].get(tier, 0)}"
        )
    print("counted services already carrying a finding, by rule:")
    for rule, number in sorted(result["carried_rules"].items()):
        print(f"  {rule} {number}")
    print(f"files that did not parse: {result['unparsed_files']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
