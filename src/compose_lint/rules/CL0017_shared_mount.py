"""CL-0017: Shared mount propagation."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from compose_lint.models import Finding, RuleMetadata, Severity
from compose_lint.rules import BaseRule, register_rule
from compose_lint.rules._mounts import (
    _written_text,
    evidence_host_path,
    normalize_container_path,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

CIS_REF = (
    "CIS Docker Benchmark 5.20 — Ensure mount propagation mode is not set to shared"
)

# Propagation modes that let a mount created in the container appear on the host.
# `rshared` is the recursive form and the more common one in the wild; `slave`/
# `rslave` propagate host -> container only, so they are not flagged (#277 F4).
_SHARED_PROPAGATION = frozenset({"shared", "rshared"})


@register_rule
class SharedMountRule(BaseRule):
    """Detects services using shared mount propagation."""

    @property
    def metadata(self) -> RuleMetadata:
        return RuleMetadata(
            id="CL-0017",
            name="Shared mount propagation",
            description=(
                "Shared mount propagation allows mounts created inside a container "
                "to appear on the host filesystem and vice versa, breaking mount "
                "namespace isolation."
            ),
            severity=Severity.LOW,
            references=[CIS_REF],
        )

    def check(
        self,
        service_name: str,
        service_config: dict[str, Any],
        global_config: dict[str, Any],
        lines: dict[str, int],
    ) -> Iterator[Finding]:
        volumes = service_config.get("volumes", [])
        if not isinstance(volumes, list):
            return

        for i, volume in enumerate(volumes):
            if self._is_shared_short_syntax(volume) or self._is_shared_long_syntax(
                volume
            ):
                source, target = self._source_and_target(volume)
                yield self._make_finding(service_name, lines, source, target, i)

    def _source_and_target(self, volume: Any) -> tuple[str, str | None]:
        """The mount's identity: its source and target, each cleaned (ADR-024).

        The mode is left out, so editing an unrelated option keeps the alert,
        and short and long syntax give one mount one identity.
        """
        if isinstance(volume, str):
            # From the right: a source can hold a colon (`${DIR:?unset}`).
            source, target, _ = volume.rsplit(":", 2)
        else:
            # Only scalars are read. `str()` on the mapping serialized whatever
            # it contained, exponential once YAML aliases share a subtree.
            source = _written_text(volume.get("source"))
            target = _written_text(volume.get("target"))
        return (
            evidence_host_path(source) or "<long-syntax mount>",
            normalize_container_path(target) or None,
        )

    def _is_shared_short_syntax(self, volume: Any) -> bool:
        """Check for :shared suffix in short-syntax volume strings."""
        if not isinstance(volume, str):
            return False
        # Short syntax options field can contain 'shared'
        # e.g., /host:/container:shared or /host:/container:ro,shared
        parts = volume.split(":")
        if len(parts) >= 3:
            options = {opt.strip().lower() for opt in parts[-1].split(",")}
            return bool(options & _SHARED_PROPAGATION)
        return False

    def _is_shared_long_syntax(self, volume: Any) -> bool:
        """Check for bind.propagation: shared in long-syntax volumes."""
        if not isinstance(volume, dict):
            return False
        bind = volume.get("bind")
        if not isinstance(bind, dict):
            return False
        propagation = bind.get("propagation")
        return (
            isinstance(propagation, str)
            and propagation.strip().lower() in _SHARED_PROPAGATION
        )

    def _make_finding(
        self,
        service_name: str,
        lines: dict[str, int],
        source: str,
        target: str | None,
        index: int,
    ) -> Finding:
        return Finding(
            rule_id="CL-0017",
            severity=Severity.LOW,
            service=service_name,
            evidence=source,
            target=target,
            message=(
                "Service uses shared mount propagation. Mounts created inside "
                "the container will appear on the host and vice versa."
            ),
            line=lines.get(f"services.{service_name}.volumes[{index}]")
            or lines.get(f"services.{service_name}.volumes"),
            fix=(
                "Remove ':shared' from the volume mount or change "
                "bind.propagation to 'rprivate' (the default):\n"
                "  volumes:\n"
                "    - type: bind\n"
                "      source: /host/path\n"
                "      target: /container/path\n"
                "      bind:\n"
                "        propagation: rprivate"
            ),
            references=[CIS_REF],
        )
