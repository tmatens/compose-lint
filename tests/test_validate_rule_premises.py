"""Tests for the rule-premise validator's Docker-unavailable handling (#378).

Runs the actual script (scripts/validate_rule_premises.py) as a subprocess with
a PATH that hides `docker`, forcing the skip path deterministically regardless
of whether the runner has Docker.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path as _Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "validate_rule_premises.py"


def _run_without_docker(
    tmp_path: _Path, **extra_env: str
) -> subprocess.CompletedProcess[str]:
    empty_bin = tmp_path / "emptybin"
    empty_bin.mkdir()
    # Override PATH so `docker` is not found (FileNotFoundError -> skip path);
    # keep the rest of the environment so the interpreter still starts.
    env = {**os.environ, "PATH": str(empty_bin)}
    env.pop("CL_REQUIRE_DOCKER", None)
    env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
    )


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="the premise suite pulls Linux images; Windows Docker cannot",
)
def test_skip_is_loud_when_docker_unavailable(tmp_path: _Path) -> None:
    result = _run_without_docker(tmp_path)
    # Default: a Docker-less contributor is not blocked, but the skip is loud.
    assert result.returncode == 0, result.stderr
    assert "SKIPPED" in result.stderr
    assert "Docker is not available" in result.stderr
    # A prominent banner, not a one-liner buried in output.
    assert result.stderr.count("!") > 20


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="the premise suite pulls Linux images; Windows Docker cannot",
)
def test_require_docker_makes_skip_a_hard_failure(tmp_path: _Path) -> None:
    result = _run_without_docker(tmp_path, CL_REQUIRE_DOCKER="1")
    assert result.returncode == 1, result.stderr
    assert "SKIPPED" in result.stderr


def test_the_mode_reader_agrees_with_the_measured_table() -> None:
    """The rules read a short-syntax mode exactly as the premise check measures.

    ``_cl0025_short_mode_tokens`` mounts each mode in ``_short_mode_cases``
    through Compose and records whether a write lands. This holds
    ``short_mode_is_read_only`` to the same table, so the reader cannot drift
    from what was measured without one of the two failing.
    """
    import importlib.util

    from compose_lint.rules._mounts import short_mode_is_read_only

    spec = importlib.util.spec_from_file_location("validate_rule_premises", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cases = module._short_mode_cases()
    assert len(cases) >= 12
    for mode, outcome in cases:
        assert short_mode_is_read_only(mode) is (outcome == "REFUSED"), mode
    assert short_mode_is_read_only(None) is False
