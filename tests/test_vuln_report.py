"""Tests for the rolling fixable-vulnerability report (scripts/vuln_report.py).

Runs the actual script as a subprocess — the same entry point CI invokes —
over synthetic pip-audit and Docker Scout payloads.

The behaviour that matters most here is the *negative* case: a missing or
malformed scanner report must fail loudly rather than render an empty
"nothing to fix" body, which would read as an all-clear.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "vuln_report.py"

PIP_AUDIT_MIXED = {
    "dependencies": [
        {
            "name": "tuf",
            "version": "6.0.0",
            "vulns": [{"id": "GHSA-qp9x-wp8f-qgjj", "fix_versions": ["7.0.0"]}],
        },
        {
            "name": "pyjwt",
            "version": "2.10.1",
            "vulns": [{"id": "PYSEC-2025-183", "fix_versions": []}],
        },
        {"name": "compose-lint", "skip_reason": "editable", "vulns": []},
    ]
}

SCOUT_SARIF = {
    "runs": [
        {
            "tool": {
                "driver": {
                    "rules": [
                        {
                            "id": "CVE-2026-0001",
                            "shortDescription": {"text": "zlib overflow"},
                            "properties": {"security-severity": "5.5"},
                        },
                        {
                            "id": "CVE-2026-0002",
                            "shortDescription": {"text": "openssl issue"},
                            "properties": {"security-severity": "9.8"},
                        },
                    ]
                }
            },
            "results": [
                {"ruleId": "CVE-2026-0001"},
                {"ruleId": "CVE-2026-0002"},
            ],
        }
    ]
}


def run(
    tmp_path: Path,
    pip_audit: object,
    sarif: object | None = None,
    *,
    extra: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    pa = tmp_path / "pip-audit.json"
    pa.write_text(json.dumps(pip_audit) if pip_audit is not None else "", "utf-8")
    out = tmp_path / "body.md"
    cmd = [sys.executable, str(SCRIPT), "--pip-audit", str(pa), "--out", str(out)]
    if sarif is not None:
        sf = tmp_path / "scout.sarif"
        sf.write_text(json.dumps(sarif), "utf-8")
        cmd += ["--scout-sarif", str(sf)]
    cmd += extra or []
    env = {**os.environ, "GITHUB_OUTPUT": str(tmp_path / "outputs.txt")}
    return subprocess.run(cmd, capture_output=True, text=True, env=env), out


def _outputs(tmp_path: Path) -> dict[str, str]:
    lines = (tmp_path / "outputs.txt").read_text("utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


CLEAN: dict[str, object] = {"dependencies": []}


def test_fixable_and_unfixable_are_separated(tmp_path: Path) -> None:
    proc, out = run(tmp_path, PIP_AUDIT_MIXED)
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")

    # The fixable advisory drives the report.
    assert "GHSA-qp9x-wp8f-qgjj" in body
    assert "7.0.0" in body
    assert "**1 fixable vulnerability**" in body

    # The unfixable one is present but demoted, and excluded from the count.
    assert "PYSEC-2025-183" in body
    assert "no fix available" in body
    assert "does not gate this issue" in body


def test_editable_skip_is_ignored(tmp_path: Path) -> None:
    _, out = run(tmp_path, PIP_AUDIT_MIXED)
    assert "compose-lint |" not in out.read_text("utf-8")


def test_clean_report_has_no_findings(tmp_path: Path) -> None:
    proc, out = run(tmp_path, {"dependencies": [], "fixes": []})
    assert proc.returncode == 0, proc.stderr
    assert "**0 fixable vulnerabilities**" in out.read_text("utf-8")
    assert "total=0" in proc.stdout


def test_image_cves_are_reported_with_severity_bands(tmp_path: Path) -> None:
    proc, out = run(tmp_path, {"dependencies": []}, SCOUT_SARIF)
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "CVE-2026-0002" in body and "critical" in body
    assert "CVE-2026-0001" in body and "medium" in body
    # Critical sorts above medium.
    assert body.index("CVE-2026-0002") < body.index("CVE-2026-0001")
    # A medium image CVE counts: fixability gates, not severity.
    assert "**2 fixable vulnerabilities**" in body
    # Neither result has a package line, so they are not folded together.
    assert len([x for x in body.splitlines() if x.startswith("| `—`")]) == 2


def _scout_result(cve: str, purl: str, fixed: str) -> dict[str, object]:
    """One result, laid out as Scout writes it: padded columns, CRLF-free."""
    lines = [
        f"Vulnerability    :{cve}",
        "Severity         :HIGH",
        f"Package          :{purl}",
        f"Affected range   :<{fixed}",
        f"Fixed version    :{fixed}",
        "EPSS Score       :0.002380",
    ]
    return {"ruleId": cve, "message": {"text": "".join(f"{x}   \n" for x in lines)}}


def _scout_sarif(
    scores: dict[str, str], results: list[dict[str, object]]
) -> dict[str, object]:
    rules = [
        {"id": cve, "properties": {"security-severity": score}}
        for cve, score in scores.items()
    ]
    return {"runs": [{"tool": {"driver": {"rules": rules}}, "results": results}]}


# The identifiers Scout lists one installed Wolfi package under. A subpackage
# names its source in two of them; the source package names it in one.
def _wolfi_purls(name: str, version: str, source: str) -> list[str]:
    base = f"pkg:apk/wolfi/{name}@{version}?arch=x86_64"
    upstream = "" if name == source else f"&upstream={source}"
    return [
        f"{base}&distro=wolfi",
        f"{base}&distro=wolfi-20230201{upstream}",
        f"{base}&origin={source}",
    ]


def test_image_results_are_grouped_by_source_package_and_fix(tmp_path: Path) -> None:
    libc = [
        purl
        for name in ("glibc-2.44", "glibc-2.44-locale-posix", "ld-linux-2.44")
        for purl in _wolfi_purls(name, "2.44-r33", "glibc-2.44")
    ]
    python = [
        purl
        for name in ("python-3.15", "python-3.15-base")
        for purl in _wolfi_purls(name, "3.15.3-r0", "python-3.15")
    ]
    results = [
        _scout_result(cve, purl, "2.44-r34")
        for cve in ("CVE-2026-0011", "CVE-2026-0012")
        for purl in libc
    ] + [_scout_result("CVE-2026-0013", purl, "3.15.3-r1") for purl in python]
    sarif = _scout_sarif(
        {"CVE-2026-0011": "5.0", "CVE-2026-0012": "7.5", "CVE-2026-0013": "4.3"},
        results,
    )
    proc, out = run(tmp_path, CLEAN, sarif)
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")

    # 24 results, two fixes to take. The row carries the highest severity.
    assert len(results) == 24
    rows = [line for line in body.splitlines() if line.startswith("| `")]
    assert rows == [
        (
            "| `glibc-2.44` | 2.44-r33 | 2.44-r34 | high "
            "| `CVE-2026-0011`, `CVE-2026-0012` "
            "| `glibc-2.44`, `glibc-2.44-locale-posix`, `ld-linux-2.44` |"
        ),
        (
            "| `python-3.15` | 3.15.3-r0 | 3.15.3-r1 | medium "
            "| `CVE-2026-0013` | `python-3.15`, `python-3.15-base` |"
        ),
    ]
    # The count is CVEs, not results and not rows.
    assert "**3 fixable vulnerabilities**" in body
    assert _outputs(tmp_path)["title"] == "Fixable vulnerabilities (3)"
    assert "image=3" in proc.stdout


def test_a_package_with_no_stated_source_is_its_own_row(tmp_path: Path) -> None:
    sarif = _scout_sarif(
        {"CVE-2026-0014": "3.1"},
        [
            _scout_result(
                "CVE-2026-0014",
                "pkg:deb/debian/zlib1g@1%3A1.3-1%2Bb1?os_name=debian",
                "1:1.3-2",
            )
        ],
    )
    proc, out = run(tmp_path, CLEAN, sarif)
    assert proc.returncode == 0, proc.stderr
    assert (
        "| `zlib1g` | 1:1.3-1+b1 | 1:1.3-2 | low | `CVE-2026-0014` | `zlib1g` |"
        in out.read_text("utf-8")
    )


def test_one_package_with_two_fix_versions_is_two_rows(tmp_path: Path) -> None:
    purl = "pkg:apk/wolfi/openssl@4.0.4-r4?arch=x86_64&distro=wolfi"
    sarif = _scout_sarif(
        {"CVE-2026-0015": "7.5", "CVE-2026-0016": "7.5"},
        [
            _scout_result("CVE-2026-0015", purl, "4.0.4-r5"),
            _scout_result("CVE-2026-0016", purl, "4.0.4-r6"),
        ],
    )
    proc, out = run(tmp_path, CLEAN, sarif)
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "| `openssl` | 4.0.4-r4 | 4.0.4-r5 | high | `CVE-2026-0015` |" in body
    assert "| `openssl` | 4.0.4-r4 | 4.0.4-r6 | high | `CVE-2026-0016` |" in body


def test_missing_pip_audit_report_fails_loudly(tmp_path: Path) -> None:
    out = tmp_path / "body.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--pip-audit",
            str(tmp_path / "nope.json"),
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "does not exist" in proc.stderr
    assert not out.exists(), "must not emit an all-clear body on scanner failure"


def test_empty_pip_audit_report_fails_loudly(tmp_path: Path) -> None:
    proc, out = run(tmp_path, None)
    assert proc.returncode == 1
    assert "is empty" in proc.stderr
    assert not out.exists()


def test_unexpected_pip_audit_shape_fails_loudly(tmp_path: Path) -> None:
    proc, out = run(tmp_path, {"unexpected": True})
    assert proc.returncode == 1
    assert "shape changed" in proc.stderr
    assert not out.exists()


def test_unexpected_sarif_shape_fails_loudly(tmp_path: Path) -> None:
    proc, out = run(tmp_path, {"dependencies": []}, {"not": "sarif"})
    assert proc.returncode == 1
    assert "shape changed" in proc.stderr
    assert not out.exists()


def test_report_states_it_applies_no_suppressions(tmp_path: Path) -> None:
    _, out = run(tmp_path, {"dependencies": []})
    assert "no `--ignore-vuln` suppressions" in out.read_text("utf-8")


# --- GitHub Actions advisories (zizmor known-vulnerable-actions) -----------


def _zizmor_finding(
    advisory: str,
    action: str,
    pinned: str,
    row: int,
    *,
    fix: str | None = "upgrade it",
    ident: str = "known-vulnerable-actions",
    ignored: bool = False,
    path: str = ".github/workflows/publish.yml",
) -> dict[str, object]:
    """One finding in the shape `zizmor --format json` emits (1.30)."""
    return {
        "ident": ident,
        "desc": "action has a known vulnerability",
        "determinations": {"confidence": "High", "severity": "High"},
        "ignored": ignored,
        "fixes": [{"title": fix, "disposition": "unsafe"}] if fix else [],
        "locations": [
            {
                "symbolic": {
                    "key": {"Local": {"verbatim_path": path}},
                    "annotation": advisory,
                    "kind": "Primary",
                },
                "concrete": {
                    "location": {"start_point": {"row": row, "column": 8}},
                    "feature": f"uses: {action}@{'a' * 40}",
                    "comments": [f"# {pinned}"],
                },
            }
        ],
    }


def run_zizmor(
    tmp_path: Path, findings: object | str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    zf = tmp_path / "zizmor.json"
    zf.write_text(
        findings if isinstance(findings, str) else json.dumps(findings), "utf-8"
    )
    return run(tmp_path, CLEAN, extra=["--zizmor", str(zf)])


PUBLISH_FIX = "upgrade pypa/gh-action-pypi-publish to v1.14.3"


def test_an_action_advisory_with_a_fix_opens_the_issue(tmp_path: Path) -> None:
    proc, out = run_zizmor(
        tmp_path,
        [
            _zizmor_finding(
                "GHSA-5xjx-3w67-w9x9",
                "pypa/gh-action-pypi-publish",
                "v1.14.2",
                285,
                fix=PUBLISH_FIX,
            ),
            _zizmor_finding(
                "GHSA-5xjx-3w67-w9x9",
                "pypa/gh-action-pypi-publish",
                "v1.14.2",
                624,
                fix=PUBLISH_FIX,
            ),
        ],
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    # Two uses of one action under one advisory are one row, not two.
    assert "**1 fixable vulnerability**" in body
    assert (
        "| `GHSA-5xjx-3w67-w9x9` | `pypa/gh-action-pypi-publish` | v1.14.2 | "
        f"{PUBLISH_FIX} | .github/workflows/publish.yml:286, "
        ".github/workflows/publish.yml:625 |"
    ) in body
    assert "actions=1" in proc.stdout
    outputs = _outputs(tmp_path)
    assert outputs["has_findings"] == "true"
    assert outputs["title"] == "Fixable vulnerabilities (1)"


def test_an_action_advisory_without_a_fix_does_not_gate(tmp_path: Path) -> None:
    proc, out = run_zizmor(
        tmp_path,
        [_zizmor_finding("GHSA-nofx-nofx-nofx", "acme/tool", "v2", 9, fix=None)],
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "**0 fixable vulnerabilities**" in body
    assert "`GHSA-nofx-nofx-nofx` (`acme/tool`)" in body
    assert "does not gate this issue" in body
    assert _outputs(tmp_path)["has_findings"] == "false"


def test_other_zizmor_audits_are_left_to_ci(tmp_path: Path) -> None:
    proc, out = run_zizmor(
        tmp_path,
        [
            _zizmor_finding(
                "ignored-annotation", "acme/tool", "v1", 3, ident="unpinned-uses"
            )
        ],
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "## GitHub Actions" in body
    assert "acme/tool" not in body
    assert "**0 fixable vulnerabilities**" in body


def test_an_action_advisory_the_config_ignores_is_still_reported(
    tmp_path: Path,
) -> None:
    # Same anti-rot property as running pip-audit unsuppressed.
    _, out = run_zizmor(
        tmp_path,
        [_zizmor_finding("GHSA-ign0-ign0-ign0", "acme/tool", "v1", 3, ignored=True)],
    )
    assert "`GHSA-ign0-ign0-ign0`" in out.read_text("utf-8")


def test_without_a_zizmor_report_the_actions_section_is_omitted(
    tmp_path: Path,
) -> None:
    _, out = run(tmp_path, CLEAN)
    assert "## GitHub Actions" not in out.read_text("utf-8")


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("", "is empty"),
        ("not json", "not valid JSON"),
        ('{"findings": []}', "not a list of findings"),
        ('[{"desc": "no ident"}]', "without an 'ident'"),
    ],
)
def test_a_malformed_zizmor_report_fails_loudly(
    tmp_path: Path, payload: str, message: str
) -> None:
    proc, out = run_zizmor(tmp_path, payload)
    assert proc.returncode == 1
    assert message in proc.stderr
    assert not out.exists(), "must not emit an all-clear body on scanner failure"


# --- Image findings with no fix -------------------------------------------
#
# The unfiltered scan against the accepted list. `TODAY` is fixed so ages
# do not move with the calendar.

TODAY = "2026-11-24"
OPEN_ONE = {
    "findings": [
        {"id": "CVE-2019-1010022", "package": "glibc", "reason": "weaker mitigation"}
    ]
}


def _sarif(*ids: str, package: str = "glibc") -> dict[str, object]:
    purl = f"pkg:deb/debian/{package}@2.41-12%2Bdeb13u5?os_name=debian"
    message = f"Vulnerability    :X\nPackage          :{purl}\nFixed version    :-\n"
    return {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {"id": i, "properties": {"security-severity": "3.1"}}
                            for i in ids
                        ]
                    }
                },
                "results": [{"ruleId": i, "message": {"text": message}} for i in ids],
            }
        ]
    }


def run_image(
    tmp_path: Path,
    reported: list[str],
    *,
    fixable: list[str] | None = None,
    alerts: list[str] | None = None,
    accepted: object | None = None,
    published: dict[str, str] | None = None,
    alerts_payload: object | None = None,
    extra: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the report with the image-findings inputs.

    ``alerts`` defaults to ``reported``: both scans agree unless a test says
    otherwise. ``accepted`` defaults to ``OPEN_ONE`` when the scan reports its
    CVE and to an empty list when it does not, so a test about something else
    does not also trip the stale check. ``published`` maps a CVE to its OSV
    publication date; a CVE left out has no record, as when OSV answers 404.
    """
    if accepted is None:
        accepted = OPEN_ONE if "CVE-2019-1010022" in reported else {"findings": []}
    files = {
        "scout-all.sarif": _sarif(*reported),
        "open-findings.json": accepted,
        "scout-alerts.json": alerts_payload
        if alerts_payload is not None
        else {"rule_ids": reported if alerts is None else alerts},
    }
    for name, payload in files.items():
        (tmp_path / name).write_text(json.dumps(payload), "utf-8")
    records = tmp_path / "osv-image"
    records.mkdir()
    for cve, when in (published or {}).items():
        (records / f"{cve}.json").write_text(
            json.dumps({"id": cve, "published": when}), "utf-8"
        )
    args = [
        "--scout-all-sarif",
        str(tmp_path / "scout-all.sarif"),
        "--open-findings",
        str(tmp_path / "open-findings.json"),
        "--scout-alerts",
        str(tmp_path / "scout-alerts.json"),
        "--published-dir",
        str(records),
        "--today",
        TODAY,
        *(extra or []),
    ]
    return run(tmp_path, CLEAN, _sarif(*(fixable or [])), extra=args)


def test_an_accepted_finding_that_is_still_reported_is_quiet(tmp_path: Path) -> None:
    proc, out = run_image(tmp_path, ["CVE-2019-1010022"])
    assert proc.returncode == 0, proc.stderr
    assert "Nothing to decide. ✅" in out.read_text("utf-8")
    outputs = _outputs(tmp_path)
    assert outputs["undecided"] == "0"
    assert outputs["has_findings"] == "false"


def test_an_old_unstated_finding_opens_the_issue(tmp_path: Path) -> None:
    proc, out = run_image(
        tmp_path,
        ["CVE-2019-1010022", "CVE-2026-0009"],
        published={"CVE-2026-0009": "2026-11-10T08:00:00Z"},
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "**1 image finding to decide**" in body
    assert "| `CVE-2026-0009` | glibc | low | 2026-11-10 | 14 days |" in body
    outputs = _outputs(tmp_path)
    assert outputs["undecided"] == "1"
    assert outputs["has_findings"] == "true"
    assert outputs["title"].endswith("image findings to decide (1)")


def test_a_finding_younger_than_the_threshold_waits(tmp_path: Path) -> None:
    proc, out = run_image(
        tmp_path, ["CVE-2026-0009"], published={"CVE-2026-0009": "2026-11-11"}
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "`CVE-2026-0009` (published 13 days ago, under 14)" in body
    assert "does not gate this issue" in body
    assert _outputs(tmp_path)["has_findings"] == "false"


def test_the_threshold_is_a_parameter(tmp_path: Path) -> None:
    proc, _ = run_image(
        tmp_path,
        ["CVE-2026-0009"],
        published={"CVE-2026-0009": "2026-11-11"},
        extra=["--min-age-days", "13"],
    )
    assert proc.returncode == 0, proc.stderr
    assert _outputs(tmp_path)["undecided"] == "1"


def test_a_finding_with_no_publication_record_counts_as_old(tmp_path: Path) -> None:
    """An unknown age cannot be ruled out as recent, so it does not wait."""
    proc, out = run_image(tmp_path, ["CVE-2026-0009"])
    assert proc.returncode == 0, proc.stderr
    assert "| `CVE-2026-0009` | glibc | low | unknown | unknown |" in out.read_text(
        "utf-8"
    )
    assert _outputs(tmp_path)["undecided"] == "1"


def test_a_finding_only_one_scan_reports_waits(tmp_path: Path) -> None:
    proc, out = run_image(
        tmp_path,
        ["CVE-2026-0009"],
        alerts=[],
        published={"CVE-2026-0009": "2026-01-01"},
    )
    assert proc.returncode == 0, proc.stderr
    assert "`CVE-2026-0009` (seen by one scan only)" in out.read_text("utf-8")
    assert _outputs(tmp_path)["has_findings"] == "false"


def test_a_fixable_finding_is_left_to_the_fixable_table(tmp_path: Path) -> None:
    proc, out = run_image(
        tmp_path,
        ["CVE-2019-1010022", "CVE-2026-0009"],
        fixable=["CVE-2026-0009"],
        published={"CVE-2026-0009": "2026-01-01"},
    )
    assert proc.returncode == 0, proc.stderr
    assert "Nothing to decide. ✅" in out.read_text("utf-8")
    outputs = _outputs(tmp_path)
    assert outputs["count"] == "1"
    assert outputs["undecided"] == "0"


@pytest.mark.parametrize(
    ("reported", "fixable", "alerts", "why"),
    [
        ([], [], [], "neither scan reports it any more"),
        (["CVE-2019-1010022"], ["CVE-2019-1010022"], None, "a fix is now"),
    ],
)
def test_an_accepted_entry_that_no_longer_holds_is_stale(
    tmp_path: Path,
    reported: list[str],
    fixable: list[str],
    alerts: list[str] | None,
    why: str,
) -> None:
    proc, out = run_image(
        tmp_path, reported, fixable=fixable, alerts=alerts, accepted=OPEN_ONE
    )
    assert proc.returncode == 0, proc.stderr
    body = out.read_text("utf-8")
    assert "| `CVE-2019-1010022` | glibc |" in body and why in body
    assert _outputs(tmp_path)["has_findings"] == "true"


@pytest.mark.parametrize(
    ("reported", "alerts"),
    [([], ["CVE-2019-1010022"]), (["CVE-2019-1010022"], [])],
)
def test_an_accepted_entry_one_scan_still_reports_is_not_stale(
    tmp_path: Path, reported: list[str], alerts: list[str]
) -> None:
    proc, out = run_image(tmp_path, reported, alerts=alerts, accepted=OPEN_ONE)
    assert proc.returncode == 0, proc.stderr
    assert "Nothing to decide. ✅" in out.read_text("utf-8")


@pytest.mark.parametrize(
    "accepted",
    [
        {"findings": [{"id": "CVE-2019-1010022", "package": "glibc"}]},
        {"findings": [{"id": "CVE-2019-1010022", "package": "glibc", "reason": " "}]},
        {"findings": OPEN_ONE["findings"] * 2},
        {"entries": []},
    ],
)
def test_a_malformed_open_findings_list_fails_loudly(
    tmp_path: Path, accepted: object
) -> None:
    proc, out = run_image(tmp_path, [], accepted=accepted)
    assert proc.returncode == 1
    assert "open findings" in proc.stderr
    assert not out.exists()


def test_a_malformed_alert_list_fails_loudly(tmp_path: Path) -> None:
    proc, out = run_image(tmp_path, [], alerts_payload=["CVE-2019-1010022"])
    assert proc.returncode == 1
    assert "rule_ids" in proc.stderr
    assert not out.exists()


def test_a_publication_record_without_a_date_fails_loudly(tmp_path: Path) -> None:
    proc, out = run_image(tmp_path, ["CVE-2026-0009"], published={"CVE-2026-0009": ""})
    assert proc.returncode == 1
    assert "published" in proc.stderr
    assert not out.exists()


def test_the_image_inputs_must_be_given_together(tmp_path: Path) -> None:
    proc, _ = run(
        tmp_path, CLEAN, SCOUT_SARIF, extra=["--open-findings", "open-findings.json"]
    )
    assert proc.returncode == 2
    assert "must be given together" in proc.stderr


def test_without_the_image_inputs_the_section_is_omitted(tmp_path: Path) -> None:
    proc, out = run(tmp_path, CLEAN, SCOUT_SARIF)
    assert proc.returncode == 0, proc.stderr
    assert "Image findings with no fix" not in out.read_text("utf-8")


def test_the_real_open_findings_list_parses_and_matches_the_docs(
    tmp_path: Path,
) -> None:
    """The shipped list is the input in production, and docs/verifying.md
    tells readers the same thing in prose: hold the two together."""
    real = json.loads((REPO_ROOT / "docker" / "open-findings.json").read_text("utf-8"))
    ids = [f["id"] for f in real["findings"]]
    proc, out = run_image(tmp_path, ids, accepted=real)
    assert proc.returncode == 0, proc.stderr
    assert "Nothing to decide. ✅" in out.read_text("utf-8")

    doc = (REPO_ROOT / "docs" / "verifying.md").read_text("utf-8")
    section = doc.split("## What a scan of the image reports", 1)[1].split("\n## ", 1)[
        0
    ]
    rows = re.findall(r"^\| \[(CVE-\d+-\d+)\]", section, re.MULTILINE)
    assert rows == ids, "docs/verifying.md lists different open findings"
