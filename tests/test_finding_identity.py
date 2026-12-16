"""A finding's identity must not be its prose (ADR-024).

``_partial_fingerprints`` is what GitHub uses to match an alert across
commits and to deduplicate uploads. It used to digest the finding's
*message*, because the message carries the specific offending value and
that is what distinguishes two hits of one rule on one service.

The cost was that prose became API. Rewording a message — fixing a typo,
clarifying a sentence — changed the digest, and GitHub closed every
affected alert and opened a new one in its place. A docs improvement was
a breaking change, silently.

The identity is now ``(file, rule, service, evidence)``, where
``evidence`` is the offending value as structured data. That leaves one
obligation, and it is the one this module enforces: a rule that can fire
more than once for a single service **must** set ``evidence``, or its
findings collide into a single alert and the others vanish from Code
Scanning.
"""

from __future__ import annotations

import ast
import collections
import pathlib

import pytest

from compose_lint.engine import run_rules
from compose_lint.formatters.sarif import _partial_fingerprints
from compose_lint.parser import loads

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_DIRS = [REPO_ROOT / "tests"]


def _fixtures() -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for root in FIXTURE_DIRS:
        for pattern in ("*.yml", "*.yaml"):
            found.extend(sorted(root.rglob(pattern)))
    return found


def _documents() -> list[tuple[pathlib.Path, list]]:
    docs = []
    for path in _fixtures():
        try:
            data, lines = loads(path.read_text(encoding="utf-8"), base_dir=path.parent)
            findings = run_rules(data, lines)
        except Exception:  # noqa: BLE001 - non-Compose fixtures are not the subject
            continue
        if findings:
            docs.append((path, findings))
    return docs


def test_the_fixture_sweep_finds_something() -> None:
    """Guard the guard: an empty sweep would make the checks below vacuous."""
    docs = _documents()
    assert len(docs) >= 20, f"only {len(docs)} fixture documents produced findings"


def test_no_two_findings_in_one_document_share_a_fingerprint() -> None:
    """The obligation evidence exists to satisfy.

    A collision is not cosmetic: GitHub treats one fingerprint as one
    alert, so the second finding is not shown at all. A rule that grew a
    second per-service finding without evidence would silently hide it.
    """
    offenders: dict[str, list[str]] = collections.defaultdict(list)
    for path, findings in _documents():
        seen: dict[str, list] = collections.defaultdict(list)
        for f in findings:
            digest = _partial_fingerprints(str(path), f)["composeLintFinding/v2"]
            seen[digest].append(f)
        for collided in seen.values():
            if len(collided) > 1:
                rule = collided[0].rule_id
                offenders[rule].append(
                    f"{path.name}: service={collided[0].service!r} "
                    f"x{len(collided)} (evidence={[c.evidence for c in collided]})"
                )
    assert not offenders, (
        "these rules can fire more than once per service and must set "
        "Finding.evidence to stay distinguishable:\n"
        + "\n".join(f"  {r}: {v[0]}" for r, v in sorted(offenders.items()))
    )


def test_rewording_a_message_does_not_change_the_fingerprint() -> None:
    """The whole point: prose is no longer part of the identity."""
    docs = _documents()
    path, findings = docs[0]
    original = findings[0]
    reworded = type(original)(
        **{
            **{f: getattr(original, f) for f in original.__dataclass_fields__},
            "message": original.message + " (clarified wording)",
        }
    )
    assert _partial_fingerprints(str(path), original) == _partial_fingerprints(
        str(path), reworded
    )


def test_changing_the_evidence_does_change_the_fingerprint() -> None:
    """...and the structured identity still discriminates."""
    docs = _documents()
    path, findings = docs[0]
    original = findings[0]
    altered = type(original)(
        **{
            **{f: getattr(original, f) for f in original.__dataclass_fields__},
            "evidence": (original.evidence or "") + "-different",
        }
    )
    assert _partial_fingerprints(str(path), original) != _partial_fingerprints(
        str(path), altered
    )


@pytest.mark.parametrize("field", ["rule_id", "service"])
def test_the_remaining_identity_components_still_discriminate(field: str) -> None:
    docs = _documents()
    path, findings = docs[0]
    original = findings[0]
    altered = type(original)(
        **{
            **{f: getattr(original, f) for f in original.__dataclass_fields__},
            field: str(getattr(original, field)) + "-x",
        }
    )
    assert _partial_fingerprints(str(path), original) != _partial_fingerprints(
        str(path), altered
    )


# --- The static guard: coverage must not depend on fixtures (#632 review) ---


def _rule_modules() -> list[pathlib.Path]:
    return sorted((REPO_ROOT / "src" / "compose_lint" / "rules").glob("CL*.py"))


def _finding_calls_inside_loops(tree: ast.AST) -> list[ast.Call]:
    """Every ``Finding(...)`` construction that sits inside a loop.

    A construction under ``for``/``while`` can run more than once per
    service, which is exactly the condition that requires ``evidence``.
    """
    found: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            continue
        for inner in ast.walk(node):
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Name)
                and inner.func.id == "Finding"
            ):
                found.append(inner)
    return found


def _sets_evidence(call: ast.Call) -> bool:
    return any(kw.arg == "evidence" for kw in call.keywords)


@pytest.mark.parametrize("module", _rule_modules(), ids=lambda p: p.stem)
def test_a_rule_that_can_fire_twice_sets_evidence(module: pathlib.Path) -> None:
    """Structural, because the fixture sweep only sees what fixtures cover.

    The sweep below is honest about what it observes and blind to what it
    does not: when this guard was first written, no fixture put two socket
    mounts on one service, so CL-0001 — the tool's flagship CRITICAL —
    shipped colliding into a single alert while the sweep stayed green.
    CL-0013, CL-0017 and CL-0022 were wrong the same way.

    Reading the source instead removes the dependency on someone having
    imagined the right fixture. If a rule constructs a Finding inside a
    loop, it can fire more than once per service, and its findings need
    distinguishing whether or not a fixture happens to prove it.

    A rule that legitimately cannot repeat despite looping (the loop picks
    one winner and breaks, say) should still pass ``evidence`` — it costs
    nothing and keeps this check free of exceptions to argue about.
    """
    tree = ast.parse(module.read_text(encoding="utf-8"))
    offenders = [c for c in _finding_calls_inside_loops(tree) if not _sets_evidence(c)]
    assert not offenders, (
        f"{module.name} builds a Finding inside a loop at line(s) "
        f"{[c.lineno for c in offenders]} without evidence=. It can fire more "
        "than once per service, and GitHub shows one alert per fingerprint — "
        "so the others would never appear. See ADR-024."
    )


def test_the_static_guard_actually_inspects_rules() -> None:
    """Guard the guard: a broken glob or parser would pass everything."""
    modules = _rule_modules()
    assert len(modules) >= 20, f"only found {len(modules)} rule modules"
    with_loops = [
        m for m in modules if _finding_calls_inside_loops(ast.parse(m.read_text()))
    ]
    assert len(with_loops) >= 10, (
        f"only {len(with_loops)} rules appear to build Findings in loops — "
        "the AST matcher has probably stopped matching"
    )


# --- Evidence derivations are a contract, not an implementation detail ------

# Exact evidence each rule must derive, on the fixture below. Changing a
# value here re-keys that rule's alerts for every consumer, so it has to be
# a deliberate, reviewed edit rather than a side effect of refactoring the
# rule. Normalized forms on purpose: rewriting `SYS_ADMIN` as
# `CAP_SYS_ADMIN`, or reordering a ports list, is the same configuration and
# must keep the same alert.
EVIDENCE_CONTRACT = {
    "CL-0001": {"/var/run/docker.sock", "/run/containerd/containerd.sock"},
    # `53:53` is the tcp publishing: the default protocol is not spelled out,
    # so every existing alert for a tcp port keeps its digest. Only the udp
    # sibling gains a suffix, which is what makes the two distinguishable.
    "CL-0005": {"8080:80", "3000", "53:53", "53:53/udp"},
    "CL-0009": {"apparmor", "seccomp"},
    "CL-0010": {"pid", "ipc"},
    "CL-0011": {"NET_ADMIN"},
    "CL-0013": {"/etc"},
    "CL-0016": {"/dev/sda", "b 8:*"},
    "CL-0022": {"/c1", "/c2"},
    "CL-0024": {"SYS_ADMIN"},
    "CL-0027": {"SYS_PTRACE"},
    "CL-0029": {"SYS_NICE"},
    # Added after a mutation pass showed these six derived evidence that no
    # test pinned: changing a derivation while keeping values *distinct* left
    # the whole suite green, and evidence is the SARIF fingerprint — so every
    # alert for these rules could be silently re-keyed. The collision test
    # below catches only the degenerate case where values collapse together.
    "CL-0017": {"/srv/data"},
    "CL-0020": {"POSTGRES_PASSWORD"},
    "CL-0021": {"DATABASE_URL"},
    "CL-0025": {"/etc"},
    "CL-0028": {"SYS_TIME"},
    "CL-0030": {"SYSLOG"},
    # CL-0031 fires once per service, so its evidence is the key itself.
    "CL-0031": {"use_api_socket"},
}

_CONTRACT_DOC = """
services:
  sink:
    image: x:1
    # Short *and* long syntax. Pinning only the short form left the
    # long-syntax descriptor unconstrained, which is how it came to omit
    # `protocol` and collide two publishings into one alert (#647).
    ports:
      - "8080:80"
      - "3000"
      - target: 53
        published: "53"
        protocol: tcp
      - target: 53
        published: "53"
        protocol: udp
    volumes:
      # These sources are written with doubled slashes, `/./` and a trailing
      # slash (and sink2's with doubled slashes): the host-bind rules'
      # evidence is the cleaned source (#1021).
      - //var/run/docker.sock:/var/run/docker.sock
      - /run/./containerd/containerd.sock:/s2:ro
      - /etc/:/host-etc:ro
    tmpfs: ["/c1:exec", "/c2:suid"]
    devices:
      - /dev/sda:/dev/sda
    # CL-0016's second evidence shape (#882): the rule, whitespace collapsed,
    # without its access letters.
    device_cgroup_rules: ["b  8:* rwm"]
    cap_add: [SYS_ADMIN, NET_ADMIN, SYS_NICE, SYS_PTRACE]
    security_opt: ["apparmor:unconfined", "seccomp:unconfined"]
    pid: host
    ipc: host
    use_api_socket: true
  # A second service so the six rules added below are exercised without
  # perturbing anything pinned above: `sink` mounts /etc read-only for
  # CL-0013, and CL-0025 needs the writable spelling of the same path.
  sink2:
    image: x:1
    environment:
      POSTGRES_PASSWORD: hunter2
      DATABASE_URL: "postgres://u:p@db:5432/x"
    volumes:
      - //etc//:/host-etc-rw
      - /srv/data:/data:shared
    cap_add: [SYS_TIME, SYSLOG]
"""


def _contract_evidence() -> dict[str, set[str]]:
    data, lines = loads(_CONTRACT_DOC)
    got: dict[str, set[str]] = collections.defaultdict(set)
    for f in run_rules(data, lines):
        if f.evidence is not None:
            got[f.rule_id].add(f.evidence)
    return got


@pytest.mark.parametrize("rule_id", sorted(EVIDENCE_CONTRACT))
def test_evidence_derivation_is_pinned(rule_id: str) -> None:
    """A refactor must not silently re-key a rule's alerts.

    ``evidence`` is the alert's identity, so the expression a rule derives
    it from is a consumer-facing contract even though it never appears in
    the output. Without this, tidying a rule's internals could change every
    fingerprint it produces — a partial, unannounced repeat of the v1 -> v2
    transition this design exists to make unnecessary (ADR-024).
    """
    got = _contract_evidence()
    assert got.get(rule_id) == EVIDENCE_CONTRACT[rule_id], (
        f"{rule_id} evidence changed: expected {sorted(EVIDENCE_CONTRACT[rule_id])}, "
        f"got {sorted(got.get(rule_id, []))}. If deliberate, this re-keys that "
        "rule's Code Scanning alerts — say so in the CHANGELOG's Upgrading note."
    )


def test_evidence_is_normalized_not_as_written() -> None:
    """Cosmetic rewrites of the same config must keep the same alert."""
    variants = [
        "    cap_add: [SYS_ADMIN]\n",
        "    cap_add: [CAP_SYS_ADMIN]\n",
        "    cap_add: [cap_sys_admin]\n",
    ]
    seen: set[str] = set()
    for cap in variants:
        doc = "services:\n  s:\n    image: x:1\n" + cap
        data, lines = loads(doc)
        seen.update(
            f.evidence
            for f in run_rules(data, lines)
            if f.rule_id == "CL-0024" and f.evidence is not None
        )
    assert len(seen) == 1, f"the same capability derived {len(seen)} evidences: {seen}"


# --- The mount target completes a mount's identity (#1208) ---

# Each mount rule's derived target on `_CONTRACT_DOC`, pinned the way
# EVIDENCE_CONTRACT pins evidence: changing a derivation re-keys that rule's
# alerts, so it has to be a deliberate act. `(evidence, target)` pairs.
TARGET_CONTRACT = {
    "CL-0001": {
        ("/var/run/docker.sock", "/var/run/docker.sock"),
        ("/run/containerd/containerd.sock", "/s2"),
    },
    "CL-0013": {("/etc", "/host-etc")},
    # The device only; a cgroup rule places no node and carries no target.
    "CL-0016": {("/dev/sda", "/dev/sda")},
    "CL-0017": {("/srv/data", "/data")},
    "CL-0025": {("/etc", "/host-etc-rw")},
}


@pytest.mark.parametrize("rule_id", sorted(TARGET_CONTRACT))
def test_target_derivation_is_pinned(rule_id: str) -> None:
    data, lines = loads(_CONTRACT_DOC)
    got = {
        (f.evidence, f.target)
        for f in run_rules(data, lines)
        if f.rule_id == rule_id and f.target is not None
    }
    assert got == TARGET_CONTRACT[rule_id], (
        f"{rule_id} target changed: {sorted(got)}. If deliberate, it re-keys "
        "that rule's Code Scanning alerts; announce it under Changed."
    )


def test_only_the_mount_rules_set_a_target() -> None:
    """Any other rule setting one would re-key its alerts unannounced."""
    setters = {f.rule_id for _, findings in _documents() for f in findings if f.target}
    data, lines = loads(_CONTRACT_DOC)
    setters |= {f.rule_id for f in run_rules(data, lines) if f.target}
    assert setters == set(TARGET_CONTRACT), setters


def test_a_finding_without_a_target_keeps_the_v2_digest() -> None:
    """Every rule that sets no target hashes exactly what it hashed before.

    The literal is the digest `main` produced for the #1208 reproduction
    before the target existed, for a finding identified by its host path
    alone. A target is appended to the hashed parts only when set.
    """
    data, lines = loads(
        "services:\n  a:\n    image: x:1\n    volumes:\n"
        "      - /var/run/docker.sock:/tmp/docker.sock:ro\n"
    )
    (finding,) = [f for f in run_rules(data, lines) if f.rule_id == "CL-0001"]
    untargeted = type(finding)(
        **{
            **{f: getattr(finding, f) for f in finding.__dataclass_fields__},
            "target": None,
        }
    )
    digest = _partial_fingerprints("compose.yml", untargeted)["composeLintFinding/v2"]
    assert digest == "2ab0fad5a32ca7abda2f339b27567b4306176b9d42e9b99022f5debec8d7d52d"
    targeted = _partial_fingerprints("compose.yml", finding)["composeLintFinding/v2"]
    assert targeted == (
        "181759c8d85c3d84f38276cedfc5c55be9c1c6bfa91e044a4ff3d724ca4436fa"
    )


# Two different constructs on one service, which must stay two alerts. Each
# case once shared one fingerprint (#1208).
_DISTINCT = {
    "socket twice": (
        "CL-0001",
        "    volumes:\n"
        "      - /var/run/docker.sock:/tmp/docker.sock:ro\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
    ),
    "socket as a volume and as a secret": (
        "CL-0001",
        "    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"
        "    secrets: [sock]\n"
        "secrets:\n  sock:\n    file: /var/run/docker.sock\n",
    ),
    "/etc short and long at two targets": (
        "CL-0013",
        "    volumes:\n"
        "      - /etc:/host-etc:ro\n"
        "      - {type: bind, source: /etc, target: /other-etc, read_only: true}\n",
    ),
    "/etc writable at two targets": (
        "CL-0025",
        "    volumes: ['/etc/app:/data', '/etc/app:/config']\n",
    ),
    "one source shared at two targets, long syntax": (
        "CL-0017",
        "    volumes:\n"
        "      - {type: bind, source: /srv, target: /a,"
        " bind: {propagation: shared}}\n"
        "      - {type: bind, source: /srv, target: /b,"
        " bind: {propagation: shared}}\n",
    ),
    "one device at two targets": (
        "CL-0016",
        "    devices: ['/dev/sda:/dev/sda', '/dev/sda:/dev/xvda']\n",
    ),
}


def _service(body: str) -> tuple[dict, dict]:
    head, sep, tail = body.partition("secrets:\n  sock")
    doc = "services:\n  a:\n    image: x:1\n" + head
    if sep:
        doc += sep + tail
    return loads(doc)


@pytest.mark.parametrize("case", sorted(_DISTINCT))
def test_one_host_source_at_two_targets_is_two_alerts(case: str) -> None:
    rule_id, body = _DISTINCT[case]
    data, lines = _service(body)
    digests = [
        _partial_fingerprints("compose.yml", f)["composeLintFinding/v2"]
        for f in run_rules(data, lines)
        if f.rule_id == rule_id
    ]
    assert len(digests) == 2, digests
    assert len(set(digests)) == 2, f"{case}: both findings share one fingerprint"


# One construct spelled two ways, which must stay one alert (ADR-024 §1).
_SAME = {
    "target trailing slash": (
        "CL-0013",
        "    volumes: ['/etc:/host-etc:ro']\n",
        "    volumes: ['/etc:/host-etc/:ro']\n",
    ),
    "target doubled slash and ..": (
        "CL-0013",
        "    volumes: ['/etc:/a/b:ro']\n",
        "    volumes: ['/etc:/a//c/../b:ro']\n",
    ),
    "source trailing slash": (
        "CL-0013",
        "    volumes: ['/etc:/host-etc:ro']\n",
        "    volumes: ['/etc/:/host-etc:ro']\n",
    ),
    "source doubled slash, /./ and ..": (
        "CL-0025",
        "    volumes: ['/etc/ssh:/data']\n",
        "    volumes: ['//etc/./x/..//ssh/:/data']\n",
    ),
    "short versus long syntax": (
        "CL-0025",
        "    volumes: ['/etc:/data']\n",
        "    volumes: [{type: bind, source: /etc, target: /data}]\n",
    ),
    "shared mount, source and target respelled": (
        "CL-0017",
        "    volumes: ['/srv:/data:shared']\n",
        "    volumes: ['//srv/:/x/..//data/:shared']\n",
    ),
    "shared mount, another mode option": (
        "CL-0017",
        "    volumes: ['/srv:/data:shared']\n",
        "    volumes: ['/srv:/data:ro,rshared']\n",
    ),
    "shared mount, short versus long syntax": (
        "CL-0017",
        "    volumes: ['/srv:/data:shared']\n",
        "    volumes: [{type: bind, source: /srv, target: /data,"
        " bind: {propagation: shared}}]\n",
    ),
    "device without and with its target": (
        "CL-0016",
        "    devices: ['/dev/sda']\n",
        "    devices: ['/dev/sda:/dev/sda']\n",
    ),
    "secret without and with its default target": (
        "CL-0001",
        "    secrets: [sock]\nsecrets:\n  sock:\n    file: /var/run/docker.sock\n",
        "    secrets: [{source: sock, target: sock}]\n"
        "secrets:\n  sock:\n    file: /var/run/docker.sock\n",
    ),
    "port tcp left implied": (
        "CL-0005",
        "    ports: ['8080:80']\n",
        "    ports: ['8080:80/tcp']\n",
    ),
    "port protocol case": (
        "CL-0005",
        "    ports: ['53:53/udp']\n",
        "    ports: ['53:53/UDP']\n",
    ),
    "port short versus long with protocol tcp": (
        "CL-0005",
        "    ports: ['8080:80/TCP']\n",
        "    ports: [{target: 80, published: '8080', protocol: tcp}]\n",
    ),
    "tmpfs trailing slash": (
        "CL-0022",
        "    tmpfs: ['/c1:exec']\n",
        "    tmpfs: ['/c1/:exec']\n",
    ),
}


@pytest.mark.parametrize("case", sorted(_SAME))
def test_respelling_a_construct_keeps_its_alert(case: str) -> None:
    rule_id, first, second = _SAME[case]
    digests = []
    for body in (first, second):
        data, lines = _service(body)
        (finding,) = [f for f in run_rules(data, lines) if f.rule_id == rule_id]
        digests.append(
            _partial_fingerprints("compose.yml", finding)["composeLintFinding/v2"]
        )
    assert digests[0] == digests[1], f"{case}: the spelling changed the alert"


# The same construct written twice. Each entry is its own finding, so that
# ``fix`` and a reader are told every line that has to change, and the entries
# share one fingerprint: one construct, one alert (ADR-024). Capabilities and
# ``security_opt`` values have the same cases, generated for every row of their
# spelling table (``tests/test_cap_and_security_opt_spellings.py``).
_WRITTEN_TWICE = {
    "cgroup rule twice": (
        "CL-0016",
        "    device_cgroup_rules: ['b 8:* rwm', 'b 8:* rwm']\n",
    ),
    "environment key twice": (
        "CL-0020",
        "    environment:\n"
        "      - POSTGRES_PASSWORD=Synth3ticA\n"
        "      - POSTGRES_PASSWORD=Synth3ticB\n",
    ),
    "port short and long": (
        "CL-0005",
        "    ports: ['8080:80', {target: 80, published: '8080'}]\n",
    ),
}


@pytest.mark.parametrize("case", sorted(_WRITTEN_TWICE))
def test_a_construct_written_twice_is_a_finding_per_entry_and_one_alert(
    case: str,
) -> None:
    rule_id, body = _WRITTEN_TWICE[case]
    data, lines = _service(body)
    findings = [f for f in run_rules(data, lines) if f.rule_id == rule_id]
    assert len(findings) == 2
    digests = {
        _partial_fingerprints("compose.yml", f)["composeLintFinding/v2"]
        for f in findings
    }
    assert len(digests) == 1, f"{case}: one construct became two alerts"
