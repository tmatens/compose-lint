#!/usr/bin/env python3
"""Validate each rule's premise against a live container (see AGENTS.md).

compose-lint flags *runtime* misconfigurations, so a rule is only sound if the
behavior it warns about is real in an actual container — and, for an
"absence" rule (one that fires when a hardening directive is missing), if the
insecure state is genuinely Docker's *default*. CL-0022 and CL-0023 shipped
without that check and both flagged Docker defaults (tmpfs is mounted
``noexec,nosuid,nodev`` by default; ``net.ipv4.ip_forward`` is ``1`` by
default), so they were corrected/removed.

This gate runs a short ``docker run`` per runtime-testable rule and asserts the
premise holds. It is the runtime arm of the rule-grounding bar: a new rule must
either cite a container-context source or pass a check here.

**This is a maintainer and CI tool, not part of the product.** Nothing in the
installed package opens a socket: ``check``, ``fix`` and ``--explain`` are pure
YAML analysis, the wheel does not ship this file, and the corpus pipeline never
touches a daemon either. It runs in CI's ``rule-premises`` job and by hand — a
user of compose-lint will never see its output, including the posture note.
What it validates is a rule's *premise*, on a daemon at Docker's documented
defaults, so that the word "verified" on a rule page means something specific.
It says nothing about the daemon a compose file will eventually be deployed to
(ADR-020) — compose-lint never sees that host.

Usage: ``python scripts/validate_rule_premises.py`` (needs a working **rootful**
Docker). Under rootless Docker several checks fail spuriously: the kernel
authorizes SYS_NICE/SYS_TIME/IPC_LOCK in the *init* user namespace, so their
allow legs fail even with the capability granted, and the socket-mount and
/dev/kmsg checks assume rootful paths. CI runs rootful; treat rootless-local
failures as environmental.
Exits 0 if every premise holds (or Docker is unavailable → skipped), 1 on any
failure. Rules that describe image/supply-chain or config-only concerns
(CL-0004, CL-0014, CL-0019, CL-0020, CL-0021) have no runtime state to
observe and are listed as intentionally out of scope.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

# Both images are pinned by manifest-list (OCI index) digest so CI uses no
# mutable ref. The tag stays beside the digest because Renovate looks digest
# updates up by tag: the `# renovate:` lines feed a custom manager in
# .github/renovate.json, and the rule-premises job re-proves every premise on
# the bumped image before the digest PR can merge. Keep each pin in this
# exact shape (annotation, NAME = (, one-line "name:tag@sha256:…") or
# Renovate stops seeing it.
# renovate: datasource=docker depName=busybox
IMAGE = (
    "busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
)
# python:3.13-alpine — for checks busybox can't express: syscalls needing a
# libc caller (mlockall, clock_settime) and the CL-0003 setuid-interpreter
# staging (python keeps its effective uid; busybox re-drops it).
# renovate: datasource=docker depName=python
PY_IMAGE = (
    "python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd"
)
# Rules with nothing to observe in a live container — grounded by source only.
_NON_RUNTIME = ["CL-0004", "CL-0014", "CL-0019", "CL-0020", "CL-0021"]

# Docker's default capability set, which is compiled into the daemon and has no
# flag or daemon.json key. Every capability premise is measured against it.
DEFAULT_CAPEFF = "00000000a80425fb"


def _info(field: str) -> str:
    """One projected field from ``docker info``.

    Projected rather than dumped: the full ``docker info`` output carries
    registry and proxy configuration, and nothing here needs it.
    """
    proc = subprocess.run(
        ["docker", "info", "--format", field],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.stdout.strip()


def _posture() -> tuple[list[tuple[str, str, str]], str]:
    """Report how the daemon under test departs from Docker's defaults.

    ADR-020 grounds every rule against rootful Docker Engine at its default
    configuration, so a premise measured elsewhere cannot be cited as evidence
    for one. A departure does not stop the run: measured on a no-AppArmor
    desktop, all 41 checks returned verdicts identical to the grounded host, so
    refusing outright threw away a run that was almost entirely valid. What a
    departure does is cost the run its authority — the caller marks it
    non-authoritative and exits non-zero.

    Note what this is *not*. It says nothing about the daemon a compose file
    will eventually run on: compose-lint never sees that host (ADR-020). This
    is about where the measurement was taken.

    **A clause exists here only when a check depends on it.** The first draft
    asserted five facts; two of them — an active LSM, and ``icc`` left on —
    were not measured by any check in the suite, and the LSM clause was the one
    that fired on the desktop run described above. Asserting a condition
    speculatively, in case something later needs it, buys nothing and costs
    false alarms. When the deferred CL-0006 ARP check lands it will depend on
    ``icc``, and the ``icc`` clause lands with it.

    Currently asserted, with what depends on each:

    * **default capability set** — every "denied without the capability,
      allowed with it" mapping.
    * **builtin seccomp** — ``_cl0009``, which asserts a filter is active by
      default.
    * **no uid remapping** — ``_cl0018``, which asserts an explicit ``user:``
      maps to that uid.

    Returns ``(departures, security_options)``, where each departure is
    ``(what departed, what was expected, what was observed)`` — a bare
    "posture is wrong" leaves the reader to guess which setting and what to
    change.
    """
    problems: list[tuple[str, str, str]] = []

    opts = _info("{{.SecurityOptions}}")
    if "seccomp,profile=builtin" not in opts:
        problems.append(
            ("seccomp is not the builtin profile", "name=seccomp,profile=builtin", opts)
        )
    if "name=userns" in opts:
        problems.append(("userns-remap is enabled", "no name=userns", opts))

    _, caps = _run([], ["sh", "-c", "grep ^CapEff /proc/self/status | tr -d '\t'"])
    if not caps.endswith(DEFAULT_CAPEFF):
        problems.append(
            ("capability set is not Docker's default 14", DEFAULT_CAPEFF, caps)
        )

    _, uid_map = _run([], ["cat", "/proc/self/uid_map"])
    if uid_map.split()[:2] != ["0", "0"]:
        problems.append(
            ("uid namespace is remapped", "uid_map starting '0 0'", uid_map)
        )

    return problems, opts


def _run(args: list[str], cmd: list[str], image: str = IMAGE) -> tuple[int, str]:
    """``docker run --rm <args> <image> <cmd>`` → (returncode, stdout).

    Returns *stdout only*: the container echoes the value each check inspects,
    and ``docker`` itself writes warnings to stderr — folding stderr in here
    corrupted exact/suffix matches (e.g. a stderr warning after ``SOCKET``).
    """
    proc = subprocess.run(
        ["docker", "run", "--rm", *args, image, *cmd],
        capture_output=True,
        text=True,
        timeout=90,
    )
    return proc.returncode, proc.stdout.strip()


# --- per-rule premise checks: each returns (ok, detail) ---------------------


def _cl0001() -> tuple[bool, str]:
    """Mounting the docker socket exposes a root-equivalent control channel."""
    rc, out = _run(
        ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
        ["sh", "-c", "test -S /var/run/docker.sock && echo SOCKET || echo NONE"],
    )
    return ("SOCKET" in out), f"socket in container: {out!r}"


def _cl0002() -> tuple[bool, str]:
    """--privileged grants the full capability set."""
    _, base = _run([], ["grep", "CapEff", "/proc/self/status"])
    _, priv = _run(["--privileged"], ["grep", "CapEff", "/proc/self/status"])
    return ("ffffffffff" in priv and priv != base), f"default={base} priv={priv}"


def _cl0003() -> tuple[bool, str]:
    """no-new-privileges is OFF by default (the insecure state is the default)."""
    _, base = _run([], ["grep", "NoNewPrivs", "/proc/self/status"])
    _, miti = _run(
        ["--security-opt", "no-new-privileges"],
        ["grep", "NoNewPrivs", "/proc/self/status"],
    )
    return ("0" in base and "1" in miti), f"default={base!r} mitigated={miti!r}"


def _cl0005() -> tuple[bool, str]:
    """A bare published port binds all interfaces (empty/0.0.0.0 host IP)."""
    cid = subprocess.run(
        ["docker", "create", "-p", "18080:80", IMAGE, "true"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    try:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{json .HostConfig.PortBindings}}", cid],
            capture_output=True,
            text=True,
        ).stdout.strip()
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    # Unspecified host IP serializes as "" — Docker then binds 0.0.0.0/::.
    return ('"HostIp":""' in out), f"port bindings: {out}"


def _cl0005_host_binding() -> tuple[bool, str]:
    """A network's host_binding_ipv4 is where an address-less port binds.

    CL-0005 does not flag a port with no host address when every network the
    service attaches to sets ``com.docker.network.bridge.host_binding_ipv4``
    to a loopback address (#1505). That is sound only if the daemon binds such
    a port to loopback and nowhere else, so this publishes the same bare port
    on two user-defined bridges: one that sets the option to ``127.0.0.1``,
    and a control that sets nothing, which must still bind ``0.0.0.0``.

    The containers have to be running: ``HostConfig.PortBindings`` records the
    request, an empty host address on both, and only a started container has
    the address the daemon resolved it to. ``docker port`` prints that.
    """
    tag = uuid.uuid4().hex[:8]
    option = "com.docker.network.bridge.host_binding_ipv4=127.0.0.1"
    cases = {
        "loopback": (f"clprobe-bind-{tag}-lo", ["-o", option]),
        "control": (f"clprobe-bind-{tag}-any", []),
    }
    bound: dict[str, list[str]] = {}
    try:
        for label, (name, opts) in cases.items():
            subprocess.run(
                ["docker", "network", "create", *opts, name],
                capture_output=True,
                text=True,
                timeout=90,
                check=True,
            )
            subprocess.run(
                ["docker", "run", "-d", "--name", name, "--network", name]
                + ["-p", "80", IMAGE, "sleep", "300"],
                capture_output=True,
                text=True,
                timeout=90,
                check=True,
            )
            out = subprocess.run(
                ["docker", "port", name, "80/tcp"],
                capture_output=True,
                text=True,
                timeout=90,
            ).stdout
            # `127.0.0.1:32768` or `[::]:32768`: drop the host port.
            bound[label] = sorted(line.rpartition(":")[0] for line in out.split())
    finally:
        for name, _ in cases.values():
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            subprocess.run(["docker", "network", "rm", name], capture_output=True)
    ok = bound["loopback"] == ["127.0.0.1"] and "0.0.0.0" in bound["control"]
    return ok, f"with the option: {bound['loopback']} control: {bound['control']}"


def _cl0006() -> tuple[bool, str]:
    """A container keeps ~14 default capabilities unless they are dropped."""
    _, base = _run([], ["grep", "CapEff", "/proc/self/status"])
    _, miti = _run(["--cap-drop", "ALL"], ["grep", "CapEff", "/proc/self/status"])
    base_zero = base.split()[-1].strip("0") == ""
    miti_zero = miti.split()[-1].strip("0") == ""
    return (not base_zero and miti_zero), f"default={base} dropped={miti}"


def _cl0007() -> tuple[bool, str]:
    """The root filesystem is writable by default."""
    _, base = _run([], ["sh", "-c", "touch /x 2>/dev/null && echo RW || echo RO"])
    _, miti = _run(
        ["--read-only"], ["sh", "-c", "touch /x 2>/dev/null && echo RW || echo RO"]
    )
    return (base.endswith("RW") and miti.endswith("RO")), f"default={base} ro={miti}"


def _cl0008() -> tuple[bool, str]:
    """--network host exposes the host's network interfaces."""
    _, base = _run([], ["sh", "-c", "ls /sys/class/net | tr '\\n' ' '"])
    _, host = _run(
        ["--network", "host"], ["sh", "-c", "ls /sys/class/net | tr '\\n' ' '"]
    )
    return ("docker0" in host and host != base), f"default=[{base}] host=[{host}]"


def _cl0009() -> tuple[bool, str]:
    """A seccomp filter is active by default; unconfined removes it."""
    _, base = _run([], ["grep", "Seccomp:", "/proc/self/status"])
    _, unconf = _run(
        ["--security-opt", "seccomp=unconfined"],
        ["grep", "Seccomp:", "/proc/self/status"],
    )
    return ("2" in base and "0" in unconf), f"default={base!r} unconfined={unconf!r}"


def _cl0010() -> tuple[bool, str]:
    """--pid host makes every host process visible."""
    _, base = _run([], ["sh", "-c", "ls -d /proc/[0-9]* | wc -l"])
    _, host = _run(["--pid", "host"], ["sh", "-c", "ls -d /proc/[0-9]* | wc -l"])
    return (int(host) > int(base) + 10), f"default={base} host={host}"


def _cl0011() -> tuple[bool, str]:
    """--cap-add adds the named capability to the effective set."""
    _, base = _run([], ["grep", "CapEff", "/proc/self/status"])
    _, added = _run(["--cap-add", "SYS_ADMIN"], ["grep", "CapEff", "/proc/self/status"])
    return (added != base), f"default={base} +SYS_ADMIN={added}"


def _cl0013() -> tuple[bool, str]:
    """A host bind mount exposes the host path inside the container."""
    rc, out = _run(
        ["-v", "/etc/os-release:/hostfile:ro"],
        ["sh", "-c", "test -r /hostfile && echo READABLE || echo NONE"],
    )
    return out.endswith("READABLE"), f"host file in container: {out}"


def _cl0016() -> tuple[bool, str]:
    """--device exposes a host device that is absent by default."""
    _, base = _run([], ["sh", "-c", "test -e /dev/kmsg && echo YES || echo NO"])
    _, dev = _run(
        ["--device", "/dev/kmsg"],
        ["sh", "-c", "test -e /dev/kmsg && echo YES || echo NO"],
    )
    return (base.endswith("NO") and dev.endswith("YES")), f"default={base} device={dev}"


def _cl0017() -> tuple[bool, str]:
    """A shared bind propagation is observable as 'shared' in mountinfo."""
    _, out = _run(
        ["--mount", "type=bind,source=/tmp,target=/x,bind-propagation=shared"],
        ["sh", "-c", "grep ' /x ' /proc/self/mountinfo"],
    )
    return ("shared:" in out), f"/x mountinfo: {out}"


def _cl0018() -> tuple[bool, str]:
    """An explicit user maps to that uid (root => 0)."""
    _, root = _run(["--user", "root"], ["id", "-u"])
    _, nonroot = _run(["--user", "1000"], ["id", "-u"])
    return (
        root.strip() == "0" and nonroot.strip() == "1000"
    ), f"root={root} 1000={nonroot}"


def _cl0022() -> tuple[bool, str]:
    """tmpfs is noexec by default; :exec removes it (the inverted rule's premise)."""
    _, base = _run(["--tmpfs", "/d"], ["sh", "-c", "grep ' /d ' /proc/self/mountinfo"])
    _, ex = _run(
        ["--tmpfs", "/d:exec"], ["sh", "-c", "grep ' /d ' /proc/self/mountinfo"]
    )
    return (
        "noexec" in base and "noexec" not in ex
    ), f"default has noexec={'noexec' in base}, :exec has noexec={'noexec' in ex}"


def _cl0022_dev_inert() -> tuple[bool, str]:
    """The ``dev`` tmpfs option CL-0022 does NOT flag grants nothing (ADR-028).

    Both legs create a block node (``MKNOD`` is a Docker default) and try to
    open it. With the default ``nodev`` the *mount* refuses (``Permission
    denied``); with ``:dev`` the node is openable by the mount and the **device
    cgroup** refuses instead (``Operation not permitted``). Different errno,
    same outcome — which is why flagging ``dev`` would be a finding on a config
    that changes nothing. A ``:dev`` leg that reads the device (or fails any
    other way) refutes the premise and must fail this check.

    Measured on cgroup v2. Cgroup v1 applies the same default device allow-list
    through the ``devices`` controller rather than an eBPF program, so the same
    refusal is expected but is not proven here — this check reaches its verdict
    on whatever mode the host provides, and fails if the expectation is wrong.
    """
    cmd = ["sh", "-c", "mknod /d/blk b 8 0 && head -c 1 /d/blk >/dev/null"]
    rc_nodev, err_nodev = _run_err(["--tmpfs", "/d"], cmd)
    rc_dev, err_dev = _run_err(["--tmpfs", "/d:dev"], cmd)
    mount_refused = rc_nodev != 0 and "Permission denied" in err_nodev
    cgroup_refused = rc_dev != 0 and "Operation not permitted" in err_dev
    return (
        mount_refused and cgroup_refused
    ), f"nodev: rc={rc_nodev} {err_nodev!r}; :dev: rc={rc_dev} {err_dev!r}"


# --- CL-0006 symptom-table mappings (docs/rules/CL-0006.md) -----------------
#
# The rule doc's "Determining required capabilities" table quotes verbatim
# error messages and maps each to a capability. Each check here re-proves one
# row against a live container: the operation must FAIL under ``cap_drop: ALL``
# emitting the quoted message, and SUCCEED with only the mapped capability
# added. This catches engine drift — e.g. Docker 20.10 setting
# ``ip_unprivileged_port_start=0`` silently invalidated the old "low ports need
# NET_BIND_SERVICE" folklore, which is exactly the kind of change these checks
# turn into a CI failure instead of stale documentation (#468).


def _run_err(args: list[str], cmd: list[str], image: str = IMAGE) -> tuple[int, str]:
    """``docker run --rm <args> <image> <cmd>`` → (returncode, stderr).

    The capability-failure messages the CL-0006 table quotes are emitted on
    stderr, so this helper returns stderr where ``_run`` returns stdout.
    """
    proc = subprocess.run(
        ["docker", "run", "--rm", *args, image, *cmd],
        capture_output=True,
        text=True,
        timeout=90,
    )
    return proc.returncode, proc.stderr.strip()


def _mapping(
    caps: list[str],
    cmd: list[str],
    msg: str,
    args: list[str] | None = None,
    image: str = IMAGE,
) -> tuple[bool, str]:
    """Prove one symptom→capability row (fails capless with ``msg``; works
    with only ``caps`` added)."""
    extra = args or []
    rc_deny, err = _run_err(["--cap-drop", "ALL", *extra], cmd, image)
    add = [flag for cap in caps for flag in ("--cap-add", cap)]
    rc_allow, _ = _run_err(["--cap-drop", "ALL", *add, *extra], cmd, image)
    ok = rc_deny != 0 and msg in err and rc_allow == 0
    return ok, f"denied rc={rc_deny} msg={err!r}; with {'+'.join(caps)} rc={rc_allow}"


def _t_chown() -> tuple[bool, str]:
    return _mapping(
        ["CHOWN"],
        ["sh", "-c", "touch /tmp/f && chown 1000:1000 /tmp/f"],
        "chown: /tmp/f: Operation not permitted",
    )


def _t_fowner() -> tuple[bool, str]:
    # A chmod probe is a no-op on a root-owned file — FOWNER only gates files
    # owned by *another* uid, so stage a foreign-owned dir via tmpfs uid=.
    return _mapping(
        ["FOWNER"],
        ["chmod", "0755", "/work"],
        "chmod: /work: Operation not permitted",
        args=["--tmpfs", "/work:uid=1000,mode=0700"],
    )


def _t_setuid_setgid() -> tuple[bool, str]:
    return _mapping(
        ["SETUID", "SETGID"],
        ["su", "nobody", "-s", "/bin/sh", "-c", "true"],
        "su: can't set groups: Operation not permitted",
    )


def _t_net_bind_service() -> tuple[bool, str]:
    # Only meaningful under a hardened ip_unprivileged_port_start: Docker
    # 20.10+ defaults the sysctl to 0 in each container's own network
    # namespace, so the loose leg must bind :80 with NO capability at all —
    # that default going away (or the hardened leg passing capless) is drift.
    # Poll for the listening socket instead of a fixed sleep — on a loaded
    # runner the fork-to-bind can exceed any single guess, and nc's own exit
    # status is swallowed by the backgrounding.
    bind_script = (
        "nc -l -p 80 -w 3 & i=0; while [ $i -lt 20 ]; do "
        "netstat -tln | grep -q ':80 ' && exit 0; "
        "i=$((i+1)); sleep 0.1; done; exit 1"
    )
    bind = ["sh", "-c", bind_script]
    hard = ["--sysctl", "net.ipv4.ip_unprivileged_port_start=1024"]
    rc_loose, _ = _run_err(["--cap-drop", "ALL"], bind)
    rc_deny, err = _run_err(["--cap-drop", "ALL", *hard], bind)
    rc_allow, _ = _run_err(
        ["--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", *hard], bind
    )
    ok = (
        rc_loose == 0
        and rc_deny != 0
        and "nc: bind: Permission denied" in err
        and rc_allow == 0
    )
    return ok, (
        f"loose capless rc={rc_loose}; hardened rc={rc_deny} msg={err!r}; "
        f"hardened with cap rc={rc_allow}"
    )


def _t_net_raw() -> tuple[bool, str]:
    # busybox ping uses a raw socket; other ping builds work capless via ICMP
    # datagram sockets (the doc notes the tool-dependence).
    return _mapping(
        ["NET_RAW"],
        ["ping", "-c1", "-W1", "127.0.0.1"],
        "ping: permission denied (are you root?)",
    )


def _t_mknod() -> tuple[bool, str]:
    return _mapping(
        ["MKNOD"],
        ["mknod", "/tmp/null0", "c", "1", "3"],
        "mknod: /tmp/null0: Operation not permitted",
    )


def _t_net_admin() -> tuple[bool, str]:
    # Route change in the container's own netns — NET_ADMIN is netns-scoped,
    # so granting it here touches nothing outside the container.
    return _mapping(
        ["NET_ADMIN"],
        ["ip", "route", "add", "192.0.2.0/24", "dev", "lo"],
        "ip: RTNETLINK answers: Operation not permitted",
    )


def _t_sys_nice() -> tuple[bool, str]:
    # Note EACCES ("Permission denied"), not EPERM — setpriority(2)'s
    # documented errno for lowering nice without privilege.
    return _mapping(
        ["SYS_NICE"],
        ["renice", "-n", "-5", "-p", "1"],
        "renice: setpriority: Permission denied",
    )


_SETTIME_PROBE = (
    "import ctypes,os,sys\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "class TS(ctypes.Structure):\n"
    "    _fields_=[('tv_sec',ctypes.c_long),('tv_nsec',ctypes.c_long)]\n"
    "ts=TS()\n"
    "libc.clock_gettime(0,ctypes.byref(ts))\n"
    "if libc.clock_settime(0,ctypes.byref(ts))!=0:\n"
    "    print('clock_settime: '+os.strerror(ctypes.get_errno()),file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


def _t_sys_time() -> tuple[bool, str]:
    # Deny leg: busybox `date -s`, keyed on the quoted message rather than the
    # exit code — busybox builds differ on whether a settime failure is fatal
    # (ours exits 1; upstream has shipped variants that print and exit 0).
    # Allow leg: a clock_gettime→clock_settime round-trip of the same timespec.
    # CLOCK_REALTIME is not namespaced, so proving the grant touches the HOST
    # clock — the round-trip bounds that to microseconds of drift instead of
    # `date -s`'s up-to-a-second backward step.
    # Set-to-now even on the deny leg: if a broken engine ever let it through,
    # the "failure" must still be a harmless no-op, never a step to epoch 0.
    rc_deny, err = _run_err(["--cap-drop", "ALL"], ["sh", "-c", "date -s @$(date +%s)"])
    rc_allow, allow_err = _run_err(
        ["--cap-drop", "ALL", "--cap-add", "SYS_TIME"],
        ["python", "-c", _SETTIME_PROBE],
        image=PY_IMAGE,
    )
    msg = "date: can't set date: Operation not permitted"
    ok = msg in err and rc_allow == 0
    return ok, (
        f"denied msg={err!r}; settime round-trip with SYS_TIME "
        f"rc={rc_allow} {allow_err!r}"
    )


def _t_kill() -> tuple[bool, str]:
    # kill(2) across uids: PID 1 runs as uid 1000, the exec'd root shell
    # (inheriting the container's dropped caps) signals it — EPERM without
    # CAP_KILL even for root.
    def attempt(extra: list[str]) -> tuple[int, str]:
        create = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--cap-drop",
                "ALL",
                *extra,
                "--user",
                "1000",
                IMAGE,
                "sleep",
                "60",
            ],
            capture_output=True,
            text=True,
            timeout=90,
        )
        cid = create.stdout.strip()
        if create.returncode != 0 or not cid:
            # Surface as an environment error, not a premise verdict.
            raise RuntimeError(f"container create failed: {create.stderr.strip()!r}")
        try:
            proc = subprocess.run(
                ["docker", "exec", "-u", "0", cid, "kill", "-TERM", "1"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return proc.returncode, proc.stderr.strip()
        finally:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)

    rc_deny, err = attempt([])
    rc_allow, _ = attempt(["--cap-add", "KILL"])
    ok = (
        rc_deny != 0
        and "kill: can't kill pid 1: Operation not permitted" in err
        and rc_allow == 0
    )
    return ok, f"denied rc={rc_deny} msg={err!r}; with KILL rc={rc_allow}"


_MLOCK_PROBE = (
    "import ctypes,os,sys\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "if libc.mlockall(1)!=0:\n"
    "    print('mlockall: '+os.strerror(ctypes.get_errno()),file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


def _t_ipc_lock() -> tuple[bool, str]:
    # mlockall(2) with RLIMIT_MEMLOCK=0: EPERM without CAP_IPC_LOCK, allowed
    # with it (the cap bypasses the rlimit) — the vault/elasticsearch
    # memory-lock pattern. Docker's default memlock limit permits small locks
    # capless, so the rlimit must be pinned to 0 to expose the mapping.
    return _mapping(
        ["IPC_LOCK"],
        ["python", "-c", _MLOCK_PROBE],
        "mlockall: Operation not permitted",
        args=["--ulimit", "memlock=0:0"],
        image=PY_IMAGE,
    )


# --- CL-0029 premise checks (docs/rules/CL-0029.md) -------------------------
#
# CL-0029's members are priced on host *availability*, and two of the three
# already have a live mapping above: `_t_sys_nice` (renice) and `_t_ipc_lock`
# (mlockall past the rlimit). Those prove the capability is honoured; they do
# not reach the lever the rule is priced on. These two do.
#
# Both stop at *acquiring* the primitive. Neither exercises it — a check that
# actually starved the CI runner's CPUs, pinned its RAM, or stalled its opens
# would be a self-inflicted outage, and acquisition is the part that can be
# asserted deterministically anyway. That the host is what degrades follows
# from the scheduler and the lease-break path not being namespaced, and is
# recorded as reasoned in the rule's Evidence line.


def _cl0029_sys_nice() -> tuple[bool, str]:
    """SCHED_FIFO — real-time priority on the host's CPUs — needs SYS_NICE.

    ``renice`` (``_t_sys_nice``, above) proves the capability is honoured, but
    a nicer process still yields to everything; real-time priority is the lever
    this rule is priced on, because a SCHED_FIFO thread outranks every ordinary
    host process rather than competing with them.

    busybox ``chrt`` rather than a libc or raw-syscall probe. musl stubs
    ``sched_setscheduler`` to ENOSYS, so the pinned python image reports
    "denied" whatever the capability is; and the raw syscall needs a number
    that differs per architecture — 144 on x86_64, 119 on arm64 — which is a
    wrong answer waiting for the first non-amd64 runner.
    """
    return _mapping(
        ["SYS_NICE"],
        ["chrt", "-f", "50", "true"],
        "chrt: can't set pid 0's policy: Operation not permitted",
    )


# F_SETLEASE(F_WRLCK) on a file the caller does not own. Ownership is the
# discriminator -- leasing a file you own needs no capability -- so the probe
# chowns the file away from itself first, which is why CHOWN is on *both* legs.
# That leaves LEASE as the only difference between them.
_LEASE_PROBE = (
    "import fcntl,os,sys\n"
    "open('/tmp/leased','w').close()\n"
    "os.chown('/tmp/leased',12345,12345)\n"
    "fd=os.open('/tmp/leased',os.O_RDONLY)\n"
    "try:\n"
    "    fcntl.fcntl(fd,1024,1)\n"
    "except OSError as e:\n"
    "    print('F_SETLEASE: '+os.strerror(e.errno),file=sys.stderr)\n"
    "    sys.exit(1)\n"
    "fcntl.fcntl(fd,1024,2)\n"
)


def _cl0029_lease() -> tuple[bool, str]:
    """A write lease on a file the process does not own needs CAP_LEASE.

    Held against a bind-mounted host file this is what stalls the host's own
    ``open()``; the probe leases a container-local file, because blocking a
    real host path is the part that must not run on a CI machine.
    """
    deny = ["--cap-drop", "ALL", "--cap-add", "CHOWN"]
    allow = [*deny, "--cap-add", "LEASE"]
    cmd = ["python", "-c", _LEASE_PROBE]
    rc_deny, err = _run_err(deny, cmd, PY_IMAGE)
    rc_allow, _ = _run_err(allow, cmd, PY_IMAGE)
    ok = rc_deny != 0 and "F_SETLEASE: Permission denied" in err and rc_allow == 0
    return ok, f"denied rc={rc_deny} msg={err!r}; with LEASE rc={rc_allow}"


# --- CL-0030 premise check (docs/rules/CL-0030.md) --------------------------


def _cl0030_syslog() -> tuple[bool, str]:
    """SYSLOG reads the host kernel ring buffer, which is not namespaced.

    Compares **line counts, never content**: the host's kernel log is not
    something a CI log should carry, and the claim under test is reachability,
    not what happens to be in the buffer.

    Deliberately not conditioned on the host's ``kernel.dmesg_restrict``.
    Docker's default seccomp profile admits ``syslog(2)`` only for
    ``CAP_SYSLOG``, so the capless leg reads nothing even where that sysctl is
    0 and any *host* user could read everything -- measured, not assumed.
    """
    _, capless = _run(["--cap-drop", "ALL"], ["sh", "-c", "dmesg 2>/dev/null | wc -l"])
    _, granted = _run(
        ["--cap-drop", "ALL", "--cap-add", "SYSLOG"],
        ["sh", "-c", "dmesg 2>/dev/null | wc -l"],
    )
    try:
        none_capless, some_granted = int(capless) == 0, int(granted) > 0
    except ValueError:
        return False, f"unparsable line counts: capless={capless!r} SYSLOG={granted!r}"
    return (
        none_capless and some_granted
    ), f"host kernel log lines: capless={capless}, with SYSLOG={granted}"


# --- CL-0007 symptom-table mappings (docs/rules/CL-0007.md) -----------------
#
# Same contract as the CL-0006 mapping checks (ADR-016 amendment): each row of
# the rule doc's "Reading the failure" table is proven live — the write fails
# under ``--read-only`` emitting the quoted busybox message, and succeeds with
# the mapped remedy applied.


def _remedy(
    deny_args: list[str],
    allow_args: list[str],
    cmd: list[str],
    msg: str,
) -> tuple[bool, str]:
    """Prove one symptom→remedy row (fails under ``deny_args`` with ``msg``;
    works under ``allow_args``)."""
    rc_deny, err = _run_err(deny_args, cmd)
    rc_allow, _ = _run_err(allow_args, cmd)
    ok = rc_deny != 0 and msg in err and rc_allow == 0
    return ok, f"denied rc={rc_deny} msg={err!r}; remedied rc={rc_allow}"


def _t7_touch_tmpfs() -> tuple[bool, str]:
    return _remedy(
        ["--read-only"],
        ["--read-only", "--tmpfs", "/tmp"],
        ["touch", "/tmp/scratch"],
        "touch: /tmp/scratch: Read-only file system",
    )


def _t7_mkdir_tmpfs() -> tuple[bool, str]:
    # busybox mkdir -p reports the first missing parent it fails to create.
    return _remedy(
        ["--read-only"],
        ["--read-only", "--tmpfs", "/var/cache"],
        ["mkdir", "-p", "/var/cache/app"],
        "mkdir: can't create directory '/var/cache/': Read-only file system",
    )


def _t7_tmpfs_creates_mountpoint() -> tuple[bool, str]:
    # The doc's masked-symptom row: /run is absent from the busybox image, so
    # under read_only the write fails ENOENT (not EROFS) — and a tmpfs entry
    # both creates the mount point and makes it writable.
    return _remedy(
        ["--read-only"],
        ["--read-only", "--tmpfs", "/run"],
        ["touch", "/run/app.pid"],
        "touch: /run/app.pid: No such file or directory",
    )


def _t7_volume_writable() -> tuple[bool, str]:
    # The doc's persistent-data row: a named volume stays writable under
    # read_only while the rootfs is locked — the load-bearing fact behind
    # "persistent data -> named volume, never tmpfs".
    vol = "clpremise-cl0007-vol"
    subprocess.run(["docker", "volume", "create", vol], capture_output=True, timeout=90)
    try:
        rc_vol, _ = _run_err(
            ["--read-only", "-v", f"{vol}:/data"],
            [
                "touch",
                "/data/persist",
            ],
        )
        rc_root, err = _run_err(
            ["--read-only", "-v", f"{vol}:/data"],
            [
                "touch",
                "/tmp/x",
            ],
        )
    finally:
        subprocess.run(["docker", "volume", "rm", vol], capture_output=True, timeout=90)
    ok = rc_vol == 0 and rc_root != 0 and "Read-only file system" in err
    return ok, f"volume write rc={rc_vol}; rootfs write rc={rc_root} msg={err!r}"


def _t7_config_rewrite() -> tuple[bool, str]:
    # The doc's "config rewritten at startup" row: a shell redirect into /etc
    # fails under read_only, and a named volume over the directory takes the
    # write. busybox 1.38 prefixes the line with "sh: line 0:"; 1.37 prints
    # "sh:" alone, so the assertion is the part both share.
    vol = "clpremise-cl0007-etc"
    subprocess.run(["docker", "volume", "create", vol], capture_output=True, timeout=90)
    try:
        return _remedy(
            ["--read-only"],
            ["--read-only", "-v", f"{vol}:/etc"],
            ["sh", "-c", "echo x > /etc/app.conf"],
            "can't create /etc/app.conf: Read-only file system",
        )
    finally:
        subprocess.run(["docker", "volume", "rm", vol], capture_output=True, timeout=90)


def _refused(args: list[str], cmd: list[str], msg: str) -> tuple[bool, str]:
    """Prove a quoted refusal: ``cmd`` fails under ``args`` with ``msg``.

    For wordings whose remedy is not portable to every CI host (the
    AppArmor-held runner refuses ``SYS_ADMIN`` mounts and namespaces too), so
    only the refusal at Docker's defaults is asserted.
    """
    rc, err = _run_err(args, cmd)
    return rc != 0 and msg in err, f"rc={rc} msg={err!r}"


def _t24_mount_refused() -> tuple[bool, str]:
    return _refused(
        [],
        ["sh", "-c", "mkdir -p /x && mount -t tmpfs none /x"],
        "mount: permission denied (are you root?)",
    )


def _t24_unshare_refused() -> tuple[bool, str]:
    return _refused(
        [],
        ["unshare", "-U", "-r", "id", "-u"],
        "unshare: unshare(0x10000000): Operation not permitted",
    )


def _t10_sethostname_refused() -> tuple[bool, str]:
    # uts: host shares the host's hostname, but setting it needs SYS_ADMIN.
    # The command re-sets the current value, so it is harmless even if a
    # departed posture ever let it through.
    return _refused(
        ["--uts", "host"],
        ["sh", "-c", 'hostname "$(hostname)"'],
        "hostname: sethostname: Operation not permitted",
    )


def _t27_group_read() -> tuple[bool, str]:
    # CL-0027's "use a group instead of DAC_READ_SEARCH" step: a 0640 file
    # owned 1000:1000 is refused to uid 2000 and readable once group_add
    # gives it group 1000.
    vol = "clpremise-cl0027-grp"
    setup = "echo s >/data/file && chown 1000:1000 /data/file && chmod 0640 /data/file"
    subprocess.run(["docker", "volume", "create", vol], capture_output=True, timeout=90)
    try:
        _run_err(["-v", f"{vol}:/data"], ["sh", "-c", setup])
        return _remedy(
            ["--user", "2000", "-v", f"{vol}:/data"],
            ["--user", "2000", "--group-add", "1000", "-v", f"{vol}:/data"],
            ["cat", "/data/file"],
            "cat: can't open '/data/file': Permission denied",
        )
    finally:
        subprocess.run(["docker", "volume", "rm", vol], capture_output=True, timeout=90)


# --- CL-0018 / CL-0022 symptom-table mappings (#479) -----------------------
#
# Same contract as the CL-0006/CL-0007 mapping checks (ADR-016 amendment).


def _t22_exec_tmpfs() -> tuple[bool, str]:
    # Exec from a default (noexec) tmpfs fails even though the file has the x
    # bit; :exec permits it — which is exactly the option CL-0022 flags, so
    # the doc frames the remedy as relocate-first, :exec-with-reason last.
    exec_script = "cp /bin/busybox /scratch/busybox && /scratch/busybox true"
    return _remedy(
        ["--tmpfs", "/scratch"],
        ["--tmpfs", "/scratch:exec"],
        ["sh", "-c", exec_script],
        "/scratch/busybox: Permission denied",
    )


def _t18_rootfs_write() -> tuple[bool, str]:
    # Non-root write to a root-owned image path fails EACCES; the remedy row
    # is a tmpfs with uid= — see _t18_tmpfs_inherits for why bare tmpfs isn't
    # enough here.
    return _remedy(
        ["--user", "1000"],
        ["--user", "1000", "--tmpfs", "/etc:uid=1000"],
        ["touch", "/etc/app.lock"],
        "touch: /etc/app.lock: Permission denied",
    )


def _t18_tmpfs_inherits() -> tuple[bool, str]:
    # The doc's tmpfs gotcha, both halves: a tmpfs over an EXISTING image dir
    # inherits that dir's root ownership (still unwritable for uid 1000),
    # while a tmpfs at a path ABSENT from the image defaults to mode 1777.
    rc_inherit, err = _run_err(
        ["--user", "1000", "--tmpfs", "/etc"], ["touch", "/etc/app.lock"]
    )
    rc_fresh, _ = _run_err(
        ["--user", "1000", "--tmpfs", "/newpath"], ["touch", "/newpath/x"]
    )
    ok = rc_inherit != 0 and "Permission denied" in err and rc_fresh == 0
    return ok, (
        f"tmpfs over /etc rc={rc_inherit} msg={err!r}; tmpfs at absent path "
        f"rc={rc_fresh}"
    )


def _t18_volume_ownership() -> tuple[bool, str]:
    # The doc's named-volume rows: a fresh volume at a path absent from the
    # image is root-owned (non-root write fails), while a volume mounted over
    # an existing image dir copies that dir's contents AND ownership on first
    # use (busybox's /tmp is 1777, so the copy-up makes it writable).
    def attempt(vol: str, mountpoint: str, path: str) -> tuple[int, str]:
        subprocess.run(
            ["docker", "volume", "create", vol], capture_output=True, timeout=90
        )
        try:
            return _run_err(
                ["--user", "1000", "-v", f"{vol}:{mountpoint}"], ["touch", path]
            )
        finally:
            subprocess.run(
                ["docker", "volume", "rm", vol], capture_output=True, timeout=90
            )

    rc_fresh, err = attempt("clpremise-cl0018-fresh", "/data", "/data/x")
    rc_copyup, _ = attempt("clpremise-cl0018-copyup", "/tmp", "/tmp/x")
    ok = rc_fresh != 0 and "Permission denied" in err and rc_copyup == 0
    return ok, (
        f"fresh volume rc={rc_fresh} msg={err!r}; copy-up volume rc={rc_copyup}"
    )


# --- CL-0003 symptom mappings (#471 follow-on) ------------------------------
#
# Both checks use PY_IMAGE: staging a setuid interpreter needs a real ELF that
# keeps its effective uid (python does; busybox re-drops for non-suid applets),
# and alpine's su provides the root->nobody drop.

_SUID_GAIN_SCRIPT = (
    "PY=$(readlink -f $(command -v python3)); cp $PY /tmp/suidpy && "
    "chmod u+s /tmp/suidpy && "
    "su nobody -s /bin/sh -c '/tmp/suidpy -c \"import os;print(os.geteuid())\"'"
)


def _t3_setuid_inert() -> tuple[bool, str]:
    # The doc's silent-failure claim: without nnp the staged setuid python
    # gives nobody euid 0; WITH nnp the same execve SUCCEEDS (rc 0) but the
    # setuid bit is ignored — euid stays 65534, and nothing errors.
    rc_gain, out_gain = _run([], ["sh", "-c", _SUID_GAIN_SCRIPT], image=PY_IMAGE)
    rc_nnp, out_nnp = _run(
        ["--security-opt", "no-new-privileges"],
        ["sh", "-c", _SUID_GAIN_SCRIPT],
        image=PY_IMAGE,
    )
    ok = (
        rc_gain == 0
        and out_gain.strip() == "0"
        and rc_nnp == 0
        and out_nnp.strip() == "65534"
    )
    return ok, (
        f"without nnp euid={out_gain!r} rc={rc_gain}; "
        f"with nnp euid={out_nnp!r} rc={rc_nnp} (exec still succeeds)"
    )


def _t3_drop_unaffected() -> tuple[bool, str]:
    # The compatibility claim this page once got wrong: a root entrypoint
    # dropping to an unprivileged user (the gosu/su-exec pattern) works fine
    # under no-new-privileges — nnp blocks execve-time GAIN, not setuid()
    # drops. This check exists so that claim can never silently regress.
    rc, out = _run(
        ["--security-opt", "no-new-privileges"],
        ["su", "nobody", "-s", "/bin/sh", "-c", "id -u"],
        image=PY_IMAGE,
    )
    ok = rc == 0 and out.strip() == "65534"
    return ok, f"root->nobody drop under nnp rc={rc} uid={out!r}"


def _cl0001_secret_socket() -> tuple[bool | None, str]:
    """A ``secrets: file:`` socket arrives as a live, read-only bind (#736).

    Compose (not the daemon) translates a non-swarm ``file:`` secret, so this
    check drives ``docker compose`` rather than ``docker run``. The daemon
    answering through ``/run/secrets/<name>`` is the CL-0001 grant; ``ro`` in
    the container's mountinfo is why CL-0025 never sees this channel. Skipped,
    not failed, where the compose plugin is absent.
    """
    if subprocess.run(
        ["docker", "compose", "version"], capture_output=True, timeout=30
    ).returncode:
        return None, "docker compose plugin not available"
    probe = (
        "grep ' /run/secrets/dsock ' /proc/self/mountinfo | grep -q ' ro,' "
        "&& echo RO || echo RW; "
        "docker -H unix:///run/secrets/dsock version --format "
        "'{{.Server.Version}}' >/dev/null 2>&1 && echo LIVE || echo DEAD"
    )
    compose = (
        "services:\n  probe:\n    image: docker:cli\n    secrets: [dsock]\n"
        f"    command: ['sh', '-c', {probe!r}]\n"
        "secrets:\n  dsock:\n    file: /var/run/docker.sock\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "compose.yml").write_text(compose)
        proc = subprocess.run(
            ["docker", "compose", "-f", f"{tmp}/compose.yml", "run", "--rm", "probe"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                f"{tmp}/compose.yml",
                "down",
                "--remove-orphans",
            ],
            capture_output=True,
            timeout=60,
        )
    out = proc.stdout.split()
    ok = out[-2:] == ["RO", "LIVE"]
    return (
        ok,
        f"secret socket bind: {' '.join(out[-2:]) or proc.stderr.strip()[:120]!r}",
    )


def _cl0001_ro_socket() -> tuple[bool, str]:
    """``:ro`` does not neuter the socket — the API answers through it.

    ``:ro`` sets the inode permissions on the socket *file*; the Docker API is
    read-write over any connection that gets opened, so a read-only mount grants
    the same control as a read-write one. Uses ``/_ping`` — the smallest
    read-only endpoint — so the check makes no state-changing API call.
    """
    probe = (
        "import socket;"
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);"
        "s.connect('/var/run/docker.sock');"
        "s.sendall(b'GET /_ping HTTP/1.1\\r\\nHost: docker\\r\\n\\r\\n');"
        "print(s.recv(64).split(b'\\r\\n')[0].decode())"
    )
    _, out = _run(
        ["-v", "/var/run/docker.sock:/var/run/docker.sock:ro"],
        ["python", "-c", probe],
        image=PY_IMAGE,
    )
    return ("200 OK" in out), f"ro-mounted socket answered: {out!r}"


def _cl0001_nonroot_socket() -> tuple[bool | None, str]:
    """A non-root uid reaches the mounted socket only through its group.

    The socket keeps its host ownership and mode inside the container
    (``root:docker``, 660, at Docker's defaults), so a service running as a uid
    outside that group cannot open it, and adding the group is what turns the
    mount into a working API endpoint. This is the scoping assumption CL-0001
    and CL-0031 state: the Direct precondition holds for root, which is what a
    service is unless the file or the image says otherwise, and for any uid
    given the socket's group.

    Not measurable where the socket's group is root, since every non-root uid
    is then refused whatever its groups.
    """
    mount = ["-v", "/var/run/docker.sock:/var/run/docker.sock"]
    _, gid = _run(
        mount,
        ["python", "-c", "import os;print(os.stat('/var/run/docker.sock').st_gid)"],
        image=PY_IMAGE,
    )
    if not gid.isdigit() or gid == "0":
        return None, f"socket group is {gid!r}: no non-root group to grant"
    probe = (
        "import socket\n"
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
        "try:\n"
        "    s.connect('/var/run/docker.sock')\n"
        "    s.sendall(b'GET /_ping HTTP/1.1\\r\\nHost: docker\\r\\n\\r\\n')\n"
        "    print(s.recv(64).split(b'\\r\\n')[0].decode())\n"
        "except PermissionError:\n"
        "    print('REFUSED')\n"
    )
    _, outside = _run(
        [*mount, "--user", "65534:65534"], ["python", "-c", probe], image=PY_IMAGE
    )
    _, inside = _run(
        [*mount, "--user", "65534:65534", "--group-add", gid],
        ["python", "-c", probe],
        image=PY_IMAGE,
    )
    return (
        outside == "REFUSED" and "200 OK" in inside,
        f"uid 65534 outside the socket group: {outside!r}; "
        f"with the group added: {inside!r}",
    )


_BUS_SOCKET = "/run/dbus/system_bus_socket"

# A D-Bus client in the standard library, so the check needs no third image:
# EXTERNAL auth, ``Hello``, then two read-only calls. It asks the bus which
# uid it attributes to this connection, and asks the service manager for its
# ``Version`` property. Neither call changes anything on the host.
_DBUS_PROBE = r"""
import os
import socket
import struct

BUS = "org.freedesktop.DBus"
SD = "org.freedesktop.systemd1"


def pad(b, n):
    return b + b"\0" * (-len(b) % n)


def s(v):
    e = v.encode()
    return struct.pack("<I", len(e)) + e + b"\0"


def call(sock, serial, dest, path, iface, member, sig="", body=b""):
    fields = b""
    named = ((1, "o", path), (2, "s", iface), (3, "s", member), (6, "s", dest))
    for code, t, val in named:
        fields = pad(fields, 8) + bytes([code, 1]) + t.encode() + b"\0" + s(val)
    if sig:
        fields = pad(fields, 8) + bytes([8, 1]) + b"g\0"
        fields += bytes([len(sig)]) + sig.encode() + b"\0"
    head = struct.pack("<cBBBIII", b"l", 1, 0, 1, len(body), serial, len(fields))
    sock.sendall(pad(head + fields, 8) + body)


def recv(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("bus closed the connection")
        buf += chunk
    return buf


def reply(sock, serial):
    while True:
        _, mtype, _, _, blen, _, flen = struct.unpack("<cBBBIII", recv(sock, 16))
        fields = recv(sock, flen + (-flen % 8))
        body = recv(sock, blen)
        pos, answers, err = 0, None, ""
        while pos < flen:
            pos += -pos % 8
            code, slen = fields[pos], fields[pos + 1]
            t = fields[pos + 2 : pos + 2 + slen].decode()
            pos += 3 + slen
            if t == "g":
                pos += fields[pos] + 2
                continue
            pos += -pos % 4
            (v,) = struct.unpack_from("<I", fields, pos)
            pos += 4
            if t == "u":
                if code == 5:
                    answers = v
            else:
                if code == 4:
                    err = fields[pos : pos + v].decode()
                pos += v + 1
        if answers == serial and mtype in (2, 3):
            return mtype == 2, err, body


sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(20)
try:
    sock.connect("/run/dbus/system_bus_socket")
    uid = str(os.getuid()).encode().hex().encode()
    sock.sendall(b"\0AUTH EXTERNAL " + uid + b"\r\n")
    if not sock.recv(256).startswith(b"OK"):
        raise PermissionError("bus refused EXTERNAL auth")
    sock.sendall(b"BEGIN\r\n")
    call(sock, 1, BUS, "/org/freedesktop/DBus", BUS, "Hello")
    ok, err, body = reply(sock, 1)
    me = body[4 : 4 + struct.unpack_from("<I", body)[0]].decode()
    if not ok:
        # The bus's own words for the refusal: an LSM that mediates D-Bus
        # names itself here, and nothing else in the reply does.
        print("HELLO", err, "|", me)
        raise SystemExit
    whose = "GetConnectionUnixUser"
    call(sock, 2, BUS, "/org/freedesktop/DBus", BUS, whose, "s", s(me))
    ok, err, body = reply(sock, 2)
    print("UID", struct.unpack_from("<I", body)[0] if ok else err)
    args = pad(s(SD + ".Manager"), 4) + s("Version")
    props = "org.freedesktop.DBus.Properties"
    call(sock, 3, SD, "/org/freedesktop/systemd1", props, "Get", "ss", args)
    ok, err, body = reply(sock, 3)
    if ok:
        (n,) = struct.unpack_from("<I", body, 4)
        print("MANAGER systemd", body[8 : 8 + n].decode())
    else:
        print("MANAGER", err)
except (OSError, EOFError) as exc:
    print("CONNECT", type(exc).__name__)
"""


def _cl0001_dbus_bus() -> tuple[bool | None, str]:
    """A bound system bus socket reaches the host's service manager (#1509).

    A container that bind-mounts the host's D-Bus system bus socket talks to
    the host's bus, and through it to the host's systemd. Two things are
    asserted, both with read-only calls so the check leaves no host state:

    * from a default container (root, default capabilities, default LSM
      profile) with the socket bound **read-only**, the bus attributes the
      connection to uid 0 and the host's ``org.freedesktop.systemd1`` answers
      a property read. ``:ro`` narrows nothing, for the reason it narrows
      nothing on the Docker socket: connecting is not a write to the mount;
    * from the same container run as uid 65534, the bus attributes the
      connection to uid 65534.

    What this does **not** assert is the last step: that systemd accepts a
    state-changing call (``StartTransientUnit``) from a bus uid of 0 and
    refuses it from any other. That was observed separately and is recorded in
    #1509; asserting it here would run a command as root on whatever host runs
    this script, a contributor's laptop included. The check pins the two facts
    that step rests on, the reach and the identity.

    ``--mount`` rather than ``-v``: ``-v`` creates a missing source as a
    directory on the host, and ``--mount`` refuses instead. Not measurable
    where the daemon's host has no system bus socket at the standard path, or
    a bus with no systemd on it.
    """
    mount = [
        "--mount",
        f"type=bind,source={_BUS_SOCKET},target={_BUS_SOCKET},readonly",
    ]
    cmd = ["python", "-c", _DBUS_PROBE]
    rc, err = _run_err(mount, ["true"], image=PY_IMAGE)
    if rc == 125 and "bind source path does not exist" in err:
        return None, f"no {_BUS_SOCKET} on the daemon's host"
    _, root = _run(mount, cmd, image=PY_IMAGE)
    _, nonroot = _run([*mount, "--user", "65534:65534"], cmd, image=PY_IMAGE)
    as_root = root.splitlines()
    detail = f"root: {root!r}; uid 65534: {nonroot!r}"
    if len(as_root) == 2 and as_root[1].startswith("MANAGER org.freedesktop.DBus."):
        return None, f"the host's bus has no systemd behind it ({detail})"
    ok = (
        len(as_root) == 2
        and as_root[0] == "UID 0"
        and as_root[1].startswith("MANAGER systemd ")
        and nonroot.splitlines()[:1] == ["UID 65534"]
    )
    return ok, detail


# A registry no one can log in to (RFC 2606 reserves .invalid), so the fixture
# login below can never be a real one, whatever a reader makes of its bytes.
_FIXTURE_REGISTRY = "registry.example.invalid"


def _host_docker_config_dir() -> Path:
    """The directory the docker CLI reads its config from on this host."""
    return Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker")


def _host_registry_logins() -> str:
    """Name the registries the deploying user's Docker config holds logins for.

    Printed once per run, as a note. ``use_api_socket`` copies those logins
    into the service, so a reader of this log should be able to see that the
    host had some and that the CL-0031 check ran on a fixture config instead.
    Registry names only: the file's values are never read out.
    """
    path = _host_docker_config_dir() / "config.json"
    try:
        config = json.loads(path.read_text())
    except (OSError, ValueError):
        return "no readable Docker config"
    if not isinstance(config, dict):
        return "no readable Docker config"
    hosts: set[str] = set()
    for key in ("auths", "credHelpers"):
        entries = config.get(key)
        if isinstance(entries, dict):
            hosts.update(str(name) for name in entries)
    store = config.get("credsStore")
    parts = [f"{len(hosts)} registry entries"]
    if hosts:
        parts.append(", ".join(sorted(hosts)))
    if isinstance(store, str) and store:
        parts.append(f"credential store {store!r} (its entries are not listed)")
    return "; ".join(parts)


def _fixture_docker_config(target: Path, *, login: bool) -> dict[str, str]:
    """Build a throwaway Docker config and return the env that selects it.

    Compose resolves what ``use_api_socket`` copies from the config the *host*
    ``DOCKER_CONFIG`` names. Pointing it at a fixture makes the check the same
    on every host, with or without logins, and means the host user's real
    logins are never the thing copied into a probe. The fixture login is
    built here rather than written as a literal so no credential-shaped string
    sits in the repository.

    The docker CLI also looks for plugins and contexts under that directory,
    so both are linked in from the real one and the current context is carried
    over. Nothing else is read from the real config.
    """
    target.mkdir()
    real = _host_docker_config_dir()
    config: dict[str, object] = {}
    try:
        current = json.loads((real / "config.json").read_text()).get("currentContext")
    except (OSError, ValueError, AttributeError):
        current = None
    if isinstance(current, str):
        config["currentContext"] = current
    for name in ("cli-plugins", "contexts"):
        if (real / name).is_dir():
            (target / name).symlink_to(real / name)
    if login:
        token = base64.b64encode(b"fixture-user:fixture-not-a-secret").decode()
        config["auths"] = {_FIXTURE_REGISTRY: {"auth": token}}
    (target / "config.json").write_text(json.dumps(config))
    return {**os.environ, "DOCKER_CONFIG": str(target)}


def _cl0031_api_socket() -> tuple[bool | None, str]:
    """``use_api_socket: true`` mounts the socket rw and copies the user's logins.

    Compose (not the daemon) implements the key, so this drives ``docker
    compose`` like the secrets-route check above, under a fixture Docker
    config (``_fixture_docker_config``) so the logins copied are never real.

    Asserted on every Compose that knows the key, from a root service on a
    host config holding one login: the socket is bind-mounted read-write, the
    daemon answers through it, ``DOCKER_CONFIG`` points at the placed config,
    ``/run/secrets/docker/config.json`` exists, and it names the fixture
    registry, which is the copy itself.

    Asserted from Compose 5.7.0, which narrowed the copy (docker/compose
    #14402): the placed file is mode 600; a service that sets its own
    ``DOCKER_CONFIG`` keeps the socket and receives no file; a host config with
    no logins places nothing; and a service running as uid 65534, outside the
    socket's group, can read neither the file nor the socket. On an older
    Compose those four are reported in the detail and not asserted.

    Skipped, not failed, where the compose plugin is absent or predates the
    key (2.37.1).
    """
    version = subprocess.run(
        ["docker", "compose", "version"], capture_output=True, text=True, timeout=30
    )
    if version.returncode:
        return None, "docker compose plugin not available"
    # No double quotes in the probes: each is embedded through repr() into a
    # YAML flow sequence, and a string holding both quote kinds comes out
    # single-quoted with backslash escapes YAML does not read.
    # `$$`: Compose interpolates `$VAR` in the file against the host env at
    # parse time; the doubled form reaches the container shell as `$VAR`.
    live = (
        "docker version --format '{{.Server.Version}}' >/dev/null 2>&1 "
        "&& echo LIVE || echo DEAD"
    )
    placed = "/run/secrets/docker/config.json"
    root_probe = (
        "grep docker.sock /proc/self/mountinfo | grep -q ' rw,' && echo RW || echo RO; "
        f"{live}; "
        "case $$DOCKER_CONFIG in /run/secrets/docker) echo CFG;; *) echo NOCFG;; esac; "
        f"[ -f {placed} ] && echo FILE || echo NOFILE; "
        f"grep -q {_FIXTURE_REGISTRY} {placed} 2>/dev/null "
        "&& echo COPIED || echo NOTCOPIED; "
        f"echo M$$(stat -c %a {placed} 2>/dev/null || echo none)"
    )
    own_probe = f"[ -e {placed} ] && echo FILE || echo NOFILE; {live}"
    nonroot_probe = (
        f"cat {placed} >/dev/null 2>&1 && echo READABLE || echo DENIED; {live}"
    )
    compose = (
        "services:\n"
        "  probe:\n    image: docker:cli\n    use_api_socket: true\n"
        f"    command: ['sh', '-c', {root_probe!r}]\n"
        "  owncfg:\n    image: docker:cli\n    use_api_socket: true\n"
        "    environment:\n      DOCKER_CONFIG: /nonexistent\n"
        f"    command: ['sh', '-c', {own_probe!r}]\n"
        "  nonroot:\n    image: docker:cli\n    use_api_socket: true\n"
        "    user: '65534:65534'\n"
        f"    command: ['sh', '-c', {nonroot_probe!r}]\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "compose.yml").write_text(compose)
        with_login = _fixture_docker_config(Path(tmp, "login"), login=True)
        no_login = _fixture_docker_config(Path(tmp, "nologin"), login=False)

        def run(service: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    f"{tmp}/compose.yml",
                    "run",
                    "--rm",
                    service,
                ],
                capture_output=True,
                text=True,
                timeout=180,
                env=env,
            )

        root = run("probe", with_login)
        legs = (
            None
            if root.returncode and "use_api_socket" in root.stderr
            else [
                run("owncfg", with_login),
                run("nonroot", with_login),
                run("probe", no_login),
            ]
        )
        subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                f"{tmp}/compose.yml",
                "down",
                "--remove-orphans",
            ],
            capture_output=True,
            timeout=60,
            env=with_login,
        )
    if legs is None:
        # The loader rejected the key: this Compose predates it.
        return None, f"compose predates use_api_socket: {version.stdout.strip()}"
    grant = root.stdout.split()[-6:]
    own, nonroot, empty = (leg.stdout.split() for leg in legs)
    ok = grant[:5] == ["RW", "LIVE", "CFG", "FILE", "COPIED"]
    narrowed = _compose_at_least(5, 7)
    if narrowed:
        ok = (
            ok
            and grant[5:] == ["M600"]
            and own[-2:] == ["NOFILE", "LIVE"]
            and nonroot[-2:] == ["DENIED", "DEAD"]
            and empty[-6:-2] == ["RW", "LIVE", "NOCFG", "NOFILE"]
        )
    return (
        ok,
        f"use_api_socket, root with one fixture login: "
        f"{' '.join(grant) or root.stderr.strip()[:120]!r}; "
        f"own DOCKER_CONFIG: {' '.join(own[-2:])!r}; "
        f"uid 65534: {' '.join(nonroot[-2:])!r}; "
        f"no logins: {' '.join(empty[-6:-2])!r}"
        + ("" if narrowed else " (pre-5.7.0 Compose: last three not asserted)"),
    )


def _compose_at_least(major: int, minor: int) -> bool | None:
    """Whether the compose plugin is at least ``major.minor``; ``None`` if absent."""
    proc = subprocess.run(
        ["docker", "compose", "version", "--short"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode:
        return None
    found = re.match(r"v?(\d+)\.(\d+)", proc.stdout.strip())
    if found is None:
        return None
    return (int(found.group(1)), int(found.group(2))) >= (major, minor)


# What one hook or job container prints about itself: uid, root filesystem,
# effective and bounding capability masks, seccomp mode, and device-node count.
# Masks and counts only; no variable's value is ever printed. No double quotes:
# the probe is embedded through repr() into a YAML flow sequence. `$$` reaches
# the container shell as `$`, because Compose interpolates `$VAR` in the file.
_UNIT_PROBE = (
    "echo U$$(id -u); "
    "touch /probe-rootfs 2>/dev/null && echo RW || echo RO; "
    "echo EFF$$(grep CapEff /proc/self/status | cut -f2); "
    "echo BND$$(grep CapBnd /proc/self/status | cut -f2); "
    "echo SEC$$(grep ^Seccomp: /proc/self/status | cut -f2); "
    "echo DEV$$(ls /dev | wc -l); "
    # `${VAR:+SET}` names presence without the value, and needs no quoting.
    "echo PARENTVAR$${PARENT_VAR:+SET} HOOKVAR$${HOOK_VAR:+SET} "
    "FILEVAR$${HOOK_FILE_VAR:+SET} PFILEVAR$${PARENT_FILE_VAR:+SET}; "
    # Which source won a key two of them set. The values are fixed markers the
    # check writes itself, compared inside the container and never printed.
    "test $${OVR:-x} = hook && echo OVRHOOK; "
    "test $${ENVWIN:-x} = env && echo ENVWINS"
)


def _unit_tokens(text: str) -> dict[str, str]:
    """One probe's output as ``{prefix: value}`` plus bare flag tokens."""
    tokens: dict[str, str] = {}
    for token in text.split():
        for prefix in ("U", "EFF", "BND", "SEC", "DEV"):
            if token.startswith(prefix) and token[len(prefix) :].isalnum():
                tokens.setdefault(prefix, token[len(prefix) :])
                break
        else:
            tokens[token] = token
    return tokens


def _hook_units() -> tuple[bool | None, str]:
    """ADR-040's measurements: what hooks and jobs deploy, on this daemon.

    Four observations ground the engine's unit model rather than a rule:

    - a ``pre_start`` hook that sets nothing inherits the parent's scalars
      (``user``, ``read_only``), its ``cap_drop`` and environment, and the
      parent's volume (the hook writes its result into it);
    - a ``pre_start`` hook that sets ``privileged`` and ``user: root`` is a
      full container: uid 0, every capability, the host's device nodes;
    - a ``post_start`` exec with ``privileged: true`` widens the bounding set
      but leaves seccomp in filter mode (mode 2), which is why it is not the
      grant CL-0002 describes;
    - below Compose 5.7, a hook's ``env_file:`` is not applied and its
      service's is not inherited; from 5.7 (docker/compose#14293) the
      service's env files apply, then the hook's own, the hook's value winning
      a key both set, and the service's ``environment:`` wins over both
      (ADR-040 §7);

    and a job with ``privileged: true`` run by ``docker compose run`` is a
    full container (ADR-040 §5). Hook containers are removed after they run,
    so each writes its tokens into a named volume a reader then prints. A
    named volume rather than a bind mount, because the daemon may not share
    this host's filesystem. Skipped, not failed, below Compose 5.6, which
    rejects ``jobs:``.
    """
    supported = _compose_at_least(5, 6)
    if supported is None:
        return None, "docker compose plugin not available"
    if not supported:
        return None, "compose predates jobs: (needs 5.6)"
    env_files_apply = bool(_compose_at_least(5, 7))

    def probe(target: str = "") -> str:
        # Grouped, so the redirect takes every line and not only the last.
        return repr(f"({_UNIT_PROBE}) > /out/{target}" if target else _UNIT_PROBE)

    compose = (
        "services:\n"
        "  app:\n"
        f"    image: {IMAGE}\n"
        "    user: '65534'\n"
        "    read_only: true\n"
        "    cap_drop: [ALL]\n"
        "    env_file: parent.env\n"
        "    environment: {PARENT_VAR: p, ENVWIN: env}\n"
        "    volumes: ['out:/out']\n"
        "    command: ['sleep', '60']\n"
        "    pre_start:\n"
        "      - user: root\n"
        "        command: ['sh', '-c', 'chmod 777 /out']\n"
        "      - environment: {HOOK_VAR: h}\n"
        "        env_file: hook.env\n"
        f"        command: ['sh', '-c', {probe('inherit')}]\n"
        "      - privileged: true\n"
        "        user: root\n"
        f"        command: ['sh', '-c', {probe('privileged')}]\n"
        "    post_start:\n"
        "      - privileged: true\n"
        "        user: root\n"
        f"        command: ['sh', '-c', {probe('exec')}]\n"
        "  reader:\n"
        f"    image: {IMAGE}\n"
        "    profiles: [read]\n"
        "    volumes: ['out:/out:ro']\n"
        "    command: ['sh', '-c', 'for f in inherit privileged exec; do "
        "echo @$$f; cat /out/$$f 2>/dev/null; done']\n"
        "volumes:\n"
        "  out: {}\n"
        "jobs:\n"
        "  probe:\n"
        f"    image: {IMAGE}\n"
        "    privileged: true\n"
        "    triggers: {manual: true}\n"
        f"    command: ['sh', '-c', {probe()}]\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "compose.yml").write_text(compose)
        Path(tmp, "parent.env").write_text(
            "PARENT_FILE_VAR=p\nOVR=parent\nENVWIN=file\n"
        )
        Path(tmp, "hook.env").write_text("HOOK_FILE_VAR=f\nOVR=hook\nENVWIN=file\n")
        base = ["docker", "compose", "-f", f"{tmp}/compose.yml", "-p", "clhookunits"]
        try:
            up = subprocess.run(
                [*base, "up", "-d", "app"], capture_output=True, text=True, timeout=300
            )
            read = subprocess.run(
                [*base, "run", "--rm", "reader"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            job = subprocess.run(
                [*base, "run", "--rm", "probe"],
                capture_output=True,
                text=True,
                timeout=120,
            )
        finally:
            subprocess.run(
                [*base, "--profile", "read", "down", "-v", "--remove-orphans"],
                capture_output=True,
                timeout=120,
            )
    if up.returncode:
        return False, f"compose up failed: {up.stderr.strip()[-160:]!r}"
    sections: dict[str, dict[str, str]] = {}
    for chunk in read.stdout.split("@")[1:]:
        name, _, body = chunk.partition("\n")
        sections[name.strip()] = _unit_tokens(body)
    sections["job"] = _unit_tokens(job.stdout)
    inherit = sections.get("inherit", {})
    privileged = sections.get("privileged", {})
    exec_ = sections.get("exec", {})
    job_ = sections.get("job", {})

    def full(tokens: dict[str, str]) -> bool:
        eff, bnd = tokens.get("EFF"), tokens.get("BND")
        return bool(eff) and eff == bnd and int(eff or "0", 16) >= (1 << 41) - 1

    observed = {
        "inherit": inherit.get("U") == "65534"
        and "RO" in inherit
        and int(inherit.get("EFF", "1"), 16) == 0
        and "PARENTVARSET" in inherit
        and "HOOKVARSET" in inherit,
        # The engine grades a hook's env files as 5.7 applies them; an older
        # Compose must still apply none, or the hook deploys values no rule saw.
        "env_file-applied" if env_files_apply else "env_file-inert": (
            all(tok in inherit for tok in ("FILEVARSET", "PFILEVARSET", "OVRHOOK"))
            and "ENVWINS" in inherit
            if env_files_apply
            else "FILEVAR" in inherit and "PFILEVAR" in inherit
        ),
        "privileged-hook": privileged.get("U") == "0"
        and full(privileged)
        and int(privileged.get("DEV", "0")) > 20,
        "exec-seccomp": exec_.get("U") == "0"
        and exec_.get("SEC") == "2"
        and int(exec_.get("BND", "0"), 16) >= (1 << 41) - 1,
        "job": job_.get("U") == "0" and full(job_) and int(job_.get("DEV", "0")) > 20,
    }
    detail = " ".join(f"{k}={'ok' if v else 'NO'}" for k, v in observed.items())
    counts = (
        f"(dev nodes: hook {privileged.get('DEV', '?')}, job {job_.get('DEV', '?')}; "
        f"exec seccomp {exec_.get('SEC', '?')})"
    )
    return all(observed.values()), f"{detail} {counts}"


def _host_block_device() -> str:
    """Name of a whole-disk block device on the *daemon's* host, or ""."""
    _, dev = _run(
        ["-v", "/dev:/hostdev:ro"],
        [
            "sh",
            "-c",
            "ls /hostdev | grep -E '^(nvme[0-9]+n[0-9]+|sd[a-z]|vd[a-z])$' | head -1",
        ],
    )
    return dev


def _cl0016_raw_disk() -> tuple[bool, str]:
    """A block device mapped via ``devices:`` is readable at default caps.

    This is what puts CL-0016 in the CRITICAL tier: no capability is added, no
    technique is needed, and the read lands on the disk backing the host
    filesystem. Reads one sector to /dev/null — nothing is written, and no disk
    content reaches the output.
    """
    dev = _host_block_device()
    if not dev:
        return False, "no whole-disk block device found under the daemon host's /dev"
    _, out = _run(
        ["--device", f"/dev/{dev}:/dev/{dev}:r"],
        ["sh", "-c", f"dd if=/dev/{dev} of=/dev/null bs=512 count=1 2>&1 | tail -1"],
    )
    return ("512 bytes" in out), f"/dev/{dev} via --device at default caps: {out!r}"


def _compose_run(compose_yaml: str, service: str) -> tuple[int, str]:
    """``docker compose run --rm <service>`` on an inline compose file.

    Returns ``(returncode, stdout)``, like ``_run``. A temp directory holds the
    compose file so ``docker compose`` has a project to resolve. Used where a
    mapping ``docker run --device`` cannot express — a ``devices:`` long-syntax
    ``source`` whose path carries a colon (``/dev/block/<maj>:<min>``).
    """
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "compose.yml"
        path.write_text(compose_yaml)
        proc = subprocess.run(
            ["docker", "compose", "-f", str(path), "run", "--rm", service],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return proc.returncode, proc.stdout.strip()


def _cl0016_dev_block() -> tuple[bool, str]:
    """A long-syntax ``source: /dev/block/<maj>:<min>`` reads the host disk.

    ``/dev/block`` holds a ``<major>:<minor>`` symlink per block device. Short
    syntax cannot name one (the colon is the field delimiter), but the
    long-syntax ``source`` passes it through, Docker resolves the symlink, and
    the disk is read at default capabilities — the same CRITICAL cell as a
    ``/dev/sd*`` mapping, reached by a spelling CL-0016 did not match until
    ``^/dev/block/`` was added. Reads one sector to /dev/null; no content
    reaches the output, and nothing is written.
    """
    disk = _cgroup_disk()
    if disk is None:
        return False, "no whole-disk block device found under the daemon host's /dev"
    dev, (major, minor) = disk
    compose_yaml = (
        "services:\n"
        "  probe:\n"
        f"    image: {IMAGE}\n"
        "    network_mode: none\n"
        "    devices:\n"
        f'      - source: "/dev/block/{major}:{minor}"\n'
        "        target: /dev/probe\n"
        "        permissions: r\n"
        "    command: sh -c 'dd if=/dev/probe of=/dev/null bs=512 count=1 2>&1 | tail -1'\n"
    )
    _, out = _compose_run(compose_yaml, "probe")
    return ("512 bytes" in out), (
        f"/dev/block/{major}:{minor} (-> /dev/{dev}) via long-syntax source: {out!r}"
    )


def _char_probe(link: str, mode: str) -> list[str]:
    """Map ``/dev/char/<link>`` by long syntax; report the node and an open.

    Prints the mapped node's type and hex ``major:minor``, then whether an
    ``open`` in ``mode`` (``>`` write-only, ``<>`` read-write) succeeds. Opening
    issues no write and no ioctl, so it changes nothing on the host.
    """
    probe = (
        "stat -c '%F %t:%T' /dev/probe; "
        f"if (exec 3{mode}/dev/probe) 2>/dev/null; "
        "then echo OPEN-OK; else echo BLOCKED; fi"
    )
    compose_yaml = (
        "services:\n"
        "  probe:\n"
        f"    image: {IMAGE}\n"
        "    network_mode: none\n"
        "    devices:\n"
        f'      - source: "/dev/char/{link}"\n'
        "        target: /dev/probe\n"
        "        permissions: rw\n"
        f'    command: ["sh", "-c", "{probe}"]\n'
    )
    _, out = _compose_run(compose_yaml, "probe")
    return out.splitlines()


def _cl0016_dev_char() -> tuple[bool | None, str]:
    """Long-syntax ``/dev/char/<maj>:<min>`` sources grant the flagged nodes.

    ``/dev/char`` is the kernel's ``<major>:<minor>`` symlink farm for
    character devices. ``1:11`` is ``/dev/kmsg``: the mapped node must be
    ``c 1,11`` and a write-only open must succeed. The kernel skips the syslog
    permission check for a write-only open of ``/dev/kmsg``, so this proves
    the device-cgroup grant whatever ``dmesg_restrict`` is. ``10:237`` is
    ``/dev/loop-control``, whose link appears only once the ``loop`` module is
    loaded: where it exists it must map ``c 10,237`` and open read-write, and
    where it does not, it is reported rather than skipped. Nothing is written and no ioctl is
    issued. SKIP only where the host has no ``/dev/char/1:11`` link.
    """
    _, links = _run(
        ["-v", "/dev:/hostdev:ro"],
        [
            "sh",
            "-c",
            "for n in 1:11 10:237; do test -L /hostdev/char/$n && echo $n; done",
        ],
    )
    present = links.split()
    if "1:11" not in present:
        return None, "the daemon host has no /dev/char/1:11 symlink"
    kmsg = _char_probe("1:11", ">")
    ok = kmsg == ["character special file 1:b", "OPEN-OK"]
    detail = f"/dev/char/1:11: {kmsg!r}"
    if "10:237" in present:
        loop = _char_probe("10:237", "<>")
        ok = ok and loop == ["character special file a:ed", "OPEN-OK"]
        detail += f"; /dev/char/10:237: {loop!r}"
    else:
        detail += "; /dev/char/10:237: no link on this host"
    return ok, detail


def _host_block_numbers(dev: str) -> tuple[int, int] | None:
    """``(major, minor)`` of ``/dev/<dev>`` on the daemon's host, or None."""
    _, out = _run(
        ["-v", "/dev:/hostdev:ro"], ["stat", "-c", "%t %T", f"/hostdev/{dev}"]
    )
    try:
        major, minor = (int(part, 16) for part in out.split())
    except ValueError:
        return None
    return major, minor


# One sector read through a node the container creates itself (or finds under a
# bind-mounted /dev), echoing only the byte count: no disk content reaches the
# output, and nothing is written.
def _cgroup_read(args: list[str], node: str, mknod: tuple[int, int] | None) -> str:
    make = f"mknod {node} b {mknod[0]} {mknod[1]} 2>/dev/null; " if mknod else ""
    _, out = _run(
        args,
        ["sh", "-c", f"{make}dd if={node} bs=512 count=1 2>/dev/null | wc -c"],
    )
    return out.strip()


def _cgroup_disk() -> tuple[str, tuple[int, int]] | None:
    dev = _host_block_device()
    numbers = _host_block_numbers(dev) if dev else None
    return (dev, numbers) if dev and numbers else None


def _cl0016_cgroup_rule() -> tuple[bool, str]:
    """``device_cgroup_rules:`` plus the default ``MKNOD`` reads the host disk.

    Why the key belongs to CL-0016 at CRITICAL (#882): the rule opens the same
    device-cgroup gate ``devices:`` does, and Docker's default capabilities let
    the container create the node. The major is read from the host, not assumed:
    NVMe sits on a dynamically allocated one.
    """
    disk = _cgroup_disk()
    if disk is None:
        return False, "no whole-disk block device found under the daemon host's /dev"
    dev, (major, minor) = disk
    rule = ["--device-cgroup-rule", f"b {major}:* r"]
    out = _cgroup_read(rule, "/dev/probe", (major, minor))
    return (
        out == "512",
        f"/dev/{dev} ({major}:{minor}) via 'b {major}:* r' + mknod: {out!r} bytes",
    )


def _cl0016_cgroup_rule_gates() -> tuple[bool, str]:
    """The conditions CL-0016 places on a cgroup rule, each measured.

    Dropping ``MKNOD`` leaves the rule with no node, so the service is not
    flagged; ``m`` alone permits creating a node but not reading it. But a
    ``/dev`` bind mount conveys the host's node, so the rule reads the disk at
    ``--cap-drop ALL`` and the exemption must not cover it.
    """
    disk = _cgroup_disk()
    if disk is None:
        return False, "no whole-disk block device found under the daemon host's /dev"
    dev, (major, minor) = disk
    rule = ["--device-cgroup-rule", f"b {major}:* r"]
    dropped = _cgroup_read([*rule, "--cap-drop", "MKNOD"], "/dev/probe", (major, minor))
    create_only = _cgroup_read(
        ["--device-cgroup-rule", f"b {major}:* m"], "/dev/probe", (major, minor)
    )
    bound = _cgroup_read(
        [*rule, "--cap-drop", "ALL", "-v", "/dev:/hostdev"], f"/hostdev/{dev}", None
    )
    ok = dropped == "0" and create_only == "0" and bound == "512"
    return ok, (
        f"cap-drop MKNOD: {dropped!r} bytes; 'm' only: {create_only!r} bytes; "
        f"/dev bind at cap-drop ALL: {bound!r} bytes"
    )


def _cl0016_cgroup_char() -> tuple[bool, str]:
    """A ``c`` cgroup rule plus the default ``MKNOD`` opens a flagged node.

    ``c 1:11`` is ``/dev/kmsg`` and ``c 10:237`` is ``/dev/loop-control``. The
    container creates each node itself, and an open succeeds only with the
    rule: write-only for kmsg (which skips the syslog check, so
    ``dmesg_restrict`` does not matter) and read-write for loop-control. The
    same open without the rule is refused by the device cgroup. Nothing is
    written and no ioctl is issued.
    """

    def opens(rule: list[str], node: str, mode: str) -> str:
        _, out = _run(
            rule,
            [
                "sh",
                "-c",
                f"mknod /dev/probe c {node} && "
                f"if (exec 3{mode}/dev/probe) 2>/dev/null; "
                "then echo OPEN-OK; else echo BLOCKED; fi",
            ],
        )
        return out

    kmsg = opens(["--device-cgroup-rule", "c 1:11 w"], "1 11", ">")
    kmsg_none = opens([], "1 11", ">")
    loop = opens(["--device-cgroup-rule", "c 10:237 rw"], "10 237", "<>")
    loop_none = opens([], "10 237", "<>")
    ok = (kmsg, kmsg_none, loop, loop_none) == (
        "OPEN-OK",
        "BLOCKED",
        "OPEN-OK",
        "BLOCKED",
    )
    return ok, (
        f"c 1:11 w: {kmsg} (no rule: {kmsg_none}); "
        f"c 10:237 rw: {loop} (no rule: {loop_none})"
    )


def _mapper_block_nodes() -> str:
    """Block nodes ``--device /dev/mapper`` maps into a container ("0" expected)."""
    _, mapper = _run(
        ["--device", "/dev/mapper:/dev/mapper"],
        ["sh", "-c", "find /dev/mapper -type b | wc -l; ls /dev/mapper | tr '\\n' ' '"],
    )
    return mapper


def _synthetic_dm_target() -> tuple[str, Callable[[], list[str]]] | None:
    """A throwaway loop-backed device-mapper target on the daemon host, or None.

    Returns ``(name, cleanup)``; ``None`` when it cannot be built — no local
    daemon (a remote ``DOCKER_HOST`` puts ``/dev/mapper`` on another host), no
    passwordless ``sudo``, or no ``losetup``/``dmsetup``/``udevadm``. Zero
    data: a 16 MiB sparse file and a linear map over it, both removed by
    ``cleanup``, which returns the teardown steps that failed (empty when
    clean). It lets the #913 check prove ``/dev/mapper`` maps no block node
    *with an active dm target present*, not merely on a host that happens to
    hold only ``control``. ``udevadm settle`` runs before returning, so the
    ``/dev/mapper/<name>`` entry udev creates is in place when the caller looks.
    """
    host = os.environ.get("DOCKER_HOST", "")
    if host and not host.startswith("unix://"):
        return None  # the dm target would not be on the daemon's host
    if any(shutil.which(tool) is None for tool in ("losetup", "dmsetup", "udevadm")):
        return None

    def _sudo(*cmd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sudo", "-n", *cmd], capture_output=True, text=True, timeout=30
        )

    name = f"clprobe{uuid.uuid4().hex[:8]}"
    img = Path(tempfile.gettempdir()) / f"{name}.img"
    try:
        subprocess.run(
            ["truncate", "-s", "16M", str(img)],
            check=True,
            capture_output=True,
            timeout=30,
        )
        setup = _sudo("losetup", "-f", "--show", str(img))
        if setup.returncode != 0:
            img.unlink(missing_ok=True)
            return None
        loop = setup.stdout.strip()
        if _sudo(
            "dmsetup", "create", name, "--table", f"0 32768 linear {loop} 0"
        ).returncode:
            _sudo("losetup", "-d", loop)
            img.unlink(missing_ok=True)
            return None
        _sudo("udevadm", "settle", "--timeout=10")
    except (subprocess.SubprocessError, OSError):
        img.unlink(missing_ok=True)
        return None

    def cleanup() -> list[str]:
        failed = [
            " ".join(cmd)
            for cmd in (("dmsetup", "remove", name), ("losetup", "-d", loop))
            if _sudo(*cmd).returncode != 0
        ]
        img.unlink(missing_ok=True)
        return failed

    return name, cleanup


def _dm_entry_is_udev_symlink(name: str) -> bool:
    """Whether the host's ``/dev/mapper/<name>`` is a symlink to a block node.

    Checked on the host side through a read-only ``/dev`` bind, because the
    container's ``--device /dev/mapper`` walk skips symlinks and so cannot see
    the entry at all. Without this, "zero block nodes mapped" would also pass
    when the entry was never created, proving nothing.
    """
    entry = f"/hostdev/mapper/{name}"
    script = f'test -L {entry} && test -b "/hostdev/mapper/$(readlink {entry})"'
    _, out = _run(["-v", "/dev:/hostdev:ro"], ["sh", "-c", f"{script} && echo SYMLINK"])
    return out == "SYMLINK"


def _cl0016_symlink_dirs_grant_no_disk() -> tuple[bool | None, str]:
    """``/dev/disk``, ``/dev/block``, ``/dev/mapper`` as directories grant no disk (#913).

    Docker's ``--device`` directory walk maps real nodes and skips symlinks, and
    these directories hold symlinks. ``/dev/disk`` and ``/dev/block`` have
    nothing else, so Docker refuses the container; ``/dev/mapper`` maps only
    ``control``. That is why CL-0016 claims ``/dev`` as a directory but not
    these (a symlink named directly is resolved, and those rows stay). SKIP
    where a host lacks one.

    Both postures are pinned. The bare posture is whatever the daemon host
    already has. The second builds a synthetic loop-backed dm target and shows
    ``/dev/mapper`` *still* maps zero block nodes while it is active — because
    udev keeps the new entry a symlink, which the walk skips. A host without
    udev (where device-mapper would create real nodes) is the one posture this
    check cannot stage, and it cannot occur on the grounded runner; the drop is
    scoped to that caveat in the rule doc. The dm leg also asserts, host-side,
    that the target's ``/dev/mapper`` entry exists as a udev symlink, so a
    zero count cannot pass vacuously. Where the target cannot be built it is
    reported and skipped locally; CI sets ``CL_REQUIRE_DM_TARGET=1``, which
    turns that skip into a failure.
    """
    dirs = "test -d /hostdev/disk && test -d /hostdev/block && test -d /hostdev/mapper"
    _, present = _run(["-v", "/dev:/hostdev:ro"], ["sh", "-c", f"{dirs} && echo ALL"])
    if present != "ALL":
        return None, "the daemon host has no /dev/disk, /dev/block or /dev/mapper"
    rc_disk, err_disk = _run_err(["--device", "/dev/disk:/dev/disk"], ["true"])
    rc_block, err_block = _run_err(["--device", "/dev/block:/dev/block"], ["true"])
    mapper = _mapper_block_nodes()
    disk_refused = rc_disk != 0 and "not a device node" in err_disk
    block_refused = rc_block != 0 and "not a device node" in err_block
    no_block = mapper.split("\n")[0].strip() == "0"

    dm = _synthetic_dm_target()
    if dm is None:
        active = "dm target not staged (no local daemon, sudo, dmsetup or udevadm)"
        # CI sets CL_REQUIRE_DM_TARGET=1 so the stronger posture the rule doc
        # cites is re-proven on every run, not silently skipped there.
        active_ok = os.environ.get("CL_REQUIRE_DM_TARGET") != "1"
    else:
        name, cleanup = dm
        try:
            symlink = _dm_entry_is_udev_symlink(name)
            with_target = _mapper_block_nodes()
        finally:
            leaked = cleanup()
        active_ok = symlink and with_target.split("\n")[0].strip() == "0"
        active = (
            f"with active dm target (host entry is a udev symlink={symlink}), "
            f"block nodes/entries: {with_target.splitlines()!r}"
        )
        if leaked:
            active += f"; teardown failed: {leaked!r}"

    return disk_refused and block_refused and no_block and active_ok, (
        f"/dev/disk refused={disk_refused}; /dev/block refused={block_refused}; "
        f"/dev/mapper block nodes/entries: "
        f"{' | '.join(mapper.splitlines())!r}; {active}"
    )


def _cl0013_dev_bind_is_gated() -> tuple[bool, str]:
    """A ``/dev`` bind conveys the nodes but not device-cgroup permission.

    The negative control for ``_cl0016``: same host, same device, same default
    capabilities — refused through a bind mount, allowed through ``--device``.
    It is why CL-0013's ``/dev`` member is not equivalent to CL-0016.
    """
    dev = _host_block_device()
    if not dev:
        return False, "no whole-disk block device found under the daemon host's /dev"
    _, out = _run(
        ["-v", "/dev:/hostdev"],
        [
            "sh",
            "-c",
            f"dd if=/hostdev/{dev} of=/dev/null bs=512 count=1 2>&1 | tail -1",
        ],
    )
    return ("not permitted" in out), f"/dev/{dev} via bind mount: {out!r}"


def _cl0025_core_pattern() -> tuple[bool, str]:
    """An rw ``/proc`` bind makes ``core_pattern`` writable at default caps.

    Docker mounts the container's own ``/proc/sys`` read-only, but a bind mount
    of the host's ``/proc`` arrives writable — which hands a container the
    ability to point the host's core-dump handler at a program of its choosing.

    The check writes back the value it just read, so the host's setting is
    unchanged whether the write is permitted or refused.
    """
    script = (
        "v=$(cat {root}/sys/kernel/core_pattern); "
        'printf "%s\\n" "$v" > {root}/sys/kernel/core_pattern 2>/dev/null '
        "&& echo WROTE || echo REFUSED"
    )
    _, bound = _run(
        ["-v", "/proc:/hostproc"], ["sh", "-c", script.format(root="/hostproc")]
    )
    _, default = _run([], ["sh", "-c", script.format(root="/proc")])
    ok = bound == "WROTE" and default == "REFUSED"
    return ok, f"rw /proc bind={bound!r}, container's own /proc={default!r}"


def _cl0025_exec_tree() -> tuple[bool, str]:
    """An rw ``/usr`` bind lets a container plant a root-owned executable on
    root's PATH; the ro bind of the same path refuses the write.

    The planted file is observed from a *second* container through its own
    bind of ``/usr/local/bin`` -- host state, not the writer's view of it --
    and removed by the writer afterwards, so the host is left as found. The
    name is unique to this check; a leftover from an aborted run is removed
    before the write so it cannot fake the observation.
    """
    probe = "cl0025-exec-tree-probe"
    plant = (
        f"rm -f /hostusr/local/bin/{probe}; "
        f'printf "#!/bin/sh\\necho probe\\n" > /hostusr/local/bin/{probe} '
        f"2>/dev/null && chmod 755 /hostusr/local/bin/{probe} && echo WROTE "
        "|| echo REFUSED"
    )
    _, rw = _run(["-v", "/usr:/hostusr"], ["sh", "-c", plant])
    _, seen = _run(
        ["-v", "/usr/local/bin:/y:ro"],
        ["sh", "-c", f"test -x /y/{probe} && stat -c %U /y/{probe} || echo ABSENT"],
    )
    _run(["-v", "/usr:/hostusr"], ["rm", "-f", f"/hostusr/local/bin/{probe}"])
    _, ro = _run(
        ["-v", "/usr:/hostusr:ro"],
        [
            "sh",
            "-c",
            f"echo x > /hostusr/local/bin/{probe} 2>/dev/null "
            "&& echo WROTE || echo REFUSED",
        ],
    )
    ok = rw == "WROTE" and seen == "root" and ro == "REFUSED"
    return (
        ok,
        f"rw /usr bind={rw!r}, owner seen by a second container={seen!r}, "
        f"ro bind={ro!r}",
    )


def _cl0025_module_tree() -> tuple[bool, str]:
    """An rw ``/lib/modules`` bind lets a container plant a file where the
    host kernel loads modules by name; the ro bind refuses (ADR-033).

    Same plant-observe-remove shape as ``_cl0025_exec_tree``, into the
    *running* kernel's module directory (``uname -r`` inside the container is
    the host's). The file is not a module and the kernel is never asked to
    load it; the writer removes it afterwards.
    """
    probe = "cl0025-module-tree-probe"
    plant = (
        f"d=/hostmod/$(uname -r); rm -f $d/{probe}; "
        f"echo probe > $d/{probe} 2>/dev/null && echo WROTE || echo REFUSED"
    )
    _, rw = _run(["-v", "/lib/modules:/hostmod"], ["sh", "-c", plant])
    _, seen = _run(
        ["-v", "/lib/modules:/y:ro"],
        ["sh", "-c", f"test -f /y/$(uname -r)/{probe} && echo PRESENT || echo ABSENT"],
    )
    _run(
        ["-v", "/lib/modules:/hostmod"],
        ["sh", "-c", f"rm -f /hostmod/$(uname -r)/{probe}"],
    )
    _, ro = _run(
        ["-v", "/lib/modules:/hostmod:ro"],
        [
            "sh",
            "-c",
            f"echo x > /hostmod/$(uname -r)/{probe} 2>/dev/null "
            "&& echo WROTE || echo REFUSED",
        ],
    )
    ok = rw == "WROTE" and seen == "PRESENT" and ro == "REFUSED"
    return ok, f"rw /lib/modules bind={rw!r}, seen ro={seen!r}, ro bind={ro!r}"


def _short_mode_cases() -> list[tuple[str, str]]:
    """Short-syntax mode strings and whether the bind they make is writable.

    The expectation is Compose's own parser (compose-go ``format/volume.go``):
    the mode is split on commas, each token is compared exactly -- no trimming,
    no case folding -- ``ro`` sets read-only, ``rw`` clears it, and an unknown
    token is ignored. So the *last* of ``ro``/``rw`` decides, and a padded or
    upper-case ``ro`` is not ``ro`` at all.
    """
    return [
        ("ro", "REFUSED"),
        ("rw", "WROTE"),
        ("ro,rw", "WROTE"),
        ("rw,ro", "REFUSED"),
        ("ro,z,rw", "WROTE"),
        ("rw,z,ro", "REFUSED"),
        ("ro,rw,ro", "REFUSED"),
        ("z,ro", "REFUSED"),
        ("ro,z", "REFUSED"),
        (" ro", "WROTE"),
        ("ro ", "WROTE"),
        ("\tro", "WROTE"),
        ("z, ro", "WROTE"),
        ("RO", "WROTE"),
    ]


def _cl0025_short_mode_tokens() -> tuple[bool, str]:
    """The last ``ro``/``rw`` token of a short-syntax mode decides the mount.

    CL-0025 grades the writable half of a host bind and CL-0013 the read-only
    half, so both depend on reading the mode the way Compose does. Reading any
    ``ro`` token as read-only graded ``/usr/bin:/x:ro,rw`` as a read-only bind
    -- no finding -- while the container could write to it.

    Each spelling binds one scratch host directory through ``docker compose
    run`` and attempts a write; nothing outside that directory is touched.
    Every service sets ``network_mode: none``: ``compose run`` otherwise
    creates the project's default network and ``--rm`` removes only the
    container, so each run of this check left a ``<project>_default`` network
    on the daemon.
    """
    cases = _short_mode_cases()
    seen: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        host = Path(tmp) / "host"
        host.mkdir()
        services = "".join(
            f"  s{i}:\n"
            f"    image: {IMAGE}\n"
            f"    network_mode: none\n"
            f"    command: [sh, -c, 'echo x > /m/probe 2>/dev/null "
            f"&& echo WROTE || echo REFUSED']\n"
            f"    volumes:\n"
            f"      - {json.dumps(f'{host}:/m:{mode}')}\n"
            for i, (mode, _) in enumerate(cases)
        )
        path = Path(tmp) / "compose.yml"
        path.write_text("services:\n" + services)
        for i in range(len(cases)):
            proc = subprocess.run(
                ["docker", "compose", "-f", str(path), "run", "--rm", f"s{i}"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            seen.append(proc.stdout.strip())
    wrong = [
        f"{mode!r}: {got!r}, expected {want!r}"
        for (mode, want), got in zip(cases, seen, strict=True)
        if got != want
    ]
    if wrong:
        return False, "; ".join(wrong)
    return True, ", ".join(
        f"{mode!r}={got}" for (mode, _), got in zip(cases, seen, strict=True)
    )


def _cl0026() -> tuple[bool, str]:
    """Memory and CPU are both unbounded by default; a limit bounds them.

    Docker imposes no default memory or CPU cap, so the absence CL-0026 flags is
    genuinely the insecure default rather than a hardening preference.
    """
    read = "echo $(cat /sys/fs/cgroup/memory.max)/$(cat /sys/fs/cgroup/cpu.max)"
    _, base = _run([], ["sh", "-c", read])
    _, limited = _run(["--memory", "64m", "--cpus", "0.5"], ["sh", "-c", read])
    mem, _, cpu = limited.partition("/")
    ok = base.startswith("max/max ") and mem != "max" and not cpu.startswith("max")
    return ok, f"default={base!r} limited={limited!r}"


_PTRACE_PROBE = (
    "import ctypes,os,subprocess,time,sys\n"
    "libc=ctypes.CDLL('libc.so.6',use_errno=True)\n"
    # Target runs as a DIFFERENT uid: same-uid tracing needs no capability at
    # all, so tracing a peer uid is the only thing SYS_PTRACE actually adds.
    "t=subprocess.Popen(['sleep','30'],user=65534)\n"
    "time.sleep(0.5)\n"
    "ctypes.set_errno(0)\n"
    "r=libc.ptrace(16,t.pid,0,0)\n"
    "e=ctypes.get_errno()\n"
    "print('ATTACH_OK' if r==0 else os.strerror(e))\n"
)


def _t_sys_ptrace() -> tuple[bool, str]:
    """SYS_PTRACE grants tracing of a *different-uid* process in this container.

    CL-0027's impact is priced on this member, so it is the one reach that has
    to be measured rather than reasoned. Same-uid tracing is not the grant --
    it succeeds with every capability dropped -- and it is additionally
    governed by ``kernel.yama.ptrace_scope``, which varies by distribution.
    The cross-uid check is ``ptrace_may_access``'s capability test and does not
    depend on that sysctl, which is why the probe crosses a uid boundary.

    SETUID/SETGID are granted on *both* legs so the only variable is
    SYS_PTRACE; without them the probe cannot spawn the target at all.
    """
    base = ["--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID"]
    _, denied = _run(base, ["python", "-c", _PTRACE_PROBE], image=PY_IMAGE)
    _, allowed = _run(
        [*base, "--cap-add", "SYS_PTRACE"],
        ["python", "-c", _PTRACE_PROBE],
        image=PY_IMAGE,
    )
    ok = "ATTACH_OK" not in denied and "ATTACH_OK" in allowed
    return ok, f"without SYS_PTRACE={denied!r}; with SYS_PTRACE={allowed!r}"


def _t_dac_read_search() -> tuple[bool, str]:
    """DAC_READ_SEARCH bypasses file-read checks *inside* the container.

    The Shocker-style host read needs a host bind mount to resolve a handle
    against, and that mount is flagged by CL-0013/CL-0025. Scored in isolation,
    what the capability grants is this: reading a file the workload uid is
    otherwise refused.
    """
    probe = (
        "echo secret > /tmp/s; chmod 000 /tmp/s; chown 65534:65534 /tmp/s; cat /tmp/s"
    )
    _, denied = _run(["--cap-drop", "ALL"], ["sh", "-c", probe])
    _, allowed = _run(
        ["--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH"], ["sh", "-c", probe]
    )
    ok = "secret" not in denied and allowed.strip() == "secret"
    return ok, f"without={denied!r}; with={allowed!r}"


_PERF_PROBE = (
    "import ctypes,struct,os,sys\n"
    "libc=ctypes.CDLL('libc.so.6',use_errno=True)\n"
    "b=bytearray(128)\n"
    "struct.pack_into('<I',b,0,1)\n"  # PERF_TYPE_SOFTWARE
    "struct.pack_into('<I',b,4,128)\n"  # attr size
    "a=(ctypes.c_char*128).from_buffer(b)\n"
    "ctypes.set_errno(0)\n"
    # pid=-1, cpu=0 -> system-wide, kernel samples included
    "fd=libc.syscall(298,ctypes.byref(a),-1,0,-1,0)\n"
    "print('PERF_OK' if fd>=0 else 'PERF_DENIED')\n"
)


def _t_perfmon() -> tuple[bool | None, str]:
    """PERFMON opens a system-wide ``perf_event_open``; without it, nothing.

    That is the premise CL-0028 prices its host-read member on, asserted at the
    grounded posture (ADR-020: upstream kernel defaults), where ``perfmon_capable()``
    lets the capability bypass ``perf_event_paranoid`` at any level.

    An earlier version of this check tried to infer the expected result from
    the sysctl value -- grant at <= 2, deny above -- and that is unsound. The
    value is not predictive: measured, a CI runner at ``perf_event_paranoid=4``
    **granted**, while Debian 13 at 3 **denied**, and Arch at 2 granted. What
    actually decides it is whether the kernel carries the downstream patch that
    demands CAP_SYS_ADMIN instead of CAP_PERFMON, and that is not visible in
    the number.

    Returns ``None`` -- not applicable -- on a host carrying that patch, rather
    than failing. It does not take the hardening on trust: it confirms that
    CAP_SYS_ADMIN opens the same event the capability was refused. If neither
    opens it, something other than the known downstream patch is in play and
    the check fails properly.

    **That signature is suggestive, not conclusive, and the skip says so.**
    "PERFMON refused, SYS_ADMIN granted" is also exactly what an upstream
    kernel that stopped honouring ``perfmon_capable()`` would look like -- a
    genuine refutation of this premise -- and SYS_ADMIN opening perf is very
    nearly unconditional, so that leg carries little discriminating power. The
    two cannot be told apart from behaviour on a single host; separating them
    needs the kernel's patch state, which this harness does not have. The skip
    therefore records the kernel version alongside the sysctl so a reader can
    make the call, and CI is where the question is actually settled: the
    ubuntu-24.04 runner grants PERFMON, so the check reaches a real verdict
    there rather than skipping.

    Without the third outcome this returned False on every Debian and Ubuntu
    host -- including the project's own grounding host -- so the suite could
    not be run to completion where its measurements were taken.
    """
    _, paranoid = _run([], ["cat", "/proc/sys/kernel/perf_event_paranoid"])
    _, denied = _run(
        ["--cap-drop", "ALL"], ["python", "-c", _PERF_PROBE], image=PY_IMAGE
    )
    _, granted = _run(
        ["--cap-drop", "ALL", "--cap-add", "PERFMON"],
        ["python", "-c", _PERF_PROBE],
        image=PY_IMAGE,
    )
    detail = (
        f"perf_event_paranoid={paranoid.strip()}; without PERFMON="
        f"{denied.strip()!r} with PERFMON={granted.strip()!r}"
    )
    if "PERF_DENIED" not in denied:
        return False, f"{detail} -- perf is open without the capability"
    if "PERF_OK" in granted:
        return True, detail
    _, admin = _run(
        ["--cap-drop", "ALL", "--cap-add", "SYS_ADMIN"],
        ["python", "-c", _PERF_PROBE],
        image=PY_IMAGE,
    )
    if "PERF_OK" in admin:
        _, kernel = _run([], ["uname", "-sr"])
        return None, (
            f"{detail}; with SYS_ADMIN={admin.strip()!r}; kernel="
            f"{kernel.strip()!r} -- consistent with the downstream perf patch "
            "(CAP_SYS_ADMIN required instead of CAP_PERFMON), so this host "
            "cannot ground the premise. NOTE: an upstream kernel that stopped "
            "honouring perfmon_capable() would present identically, and that "
            "would be a refutation -- the two are indistinguishable from "
            "behaviour here, which is why this is a skip and not a pass"
        )
    return False, (
        f"{detail}; with SYS_ADMIN={admin.strip()!r} -- neither capability "
        "opens the event, which is not the known downstream patch"
    )


# NOTE: CL-0006's ARP-overwrite leg (ADR-020 Appendix A, row 5) is not yet
# automated. It needs two containers on a shared user-defined bridge, a
# raw-socket ARP sender, and a victim whose cache is actively cycling — an
# orchestration this single-container harness has no shape for. The capability
# gate underneath it (`_t_net_raw`) *is* checked on every run; the overwrite
# itself is captured evidence in the ADR until a multi-container harness exists.
# A check returns True (premise held), False (premise refuted) or None (not
# measurable on this host -- the posture that would prove it is absent). None
# is reported as SKIP and does not fail the run, because "this host cannot
# ground this premise" is a different statement from "the premise is wrong".
CHECKS: list[tuple[str, str, Callable[[], tuple[bool | None, str]]]] = [
    ("CL-0001", "docker socket mount is root-equivalent", _cl0001),
    (
        "CL-0001",
        "premise: :ro socket is still a working API endpoint",
        _cl0001_ro_socket,
    ),
    ("CL-0002", "privileged grants full caps", _cl0002),
    ("CL-0003", "no-new-privileges off by default", _cl0003),
    ("CL-0005", "bare published port binds all interfaces", _cl0005),
    (
        "CL-0005",
        "premise: a network's host_binding_ipv4 moves a bare port to loopback",
        _cl0005_host_binding,
    ),
    ("CL-0006", "default caps present unless dropped", _cl0006),
    ("CL-0007", "rootfs writable by default", _cl0007),
    ("CL-0008", "host network exposes host interfaces", _cl0008),
    ("CL-0009", "seccomp filter active by default", _cl0009),
    ("CL-0010", "pid host exposes host processes", _cl0010),
    ("CL-0011", "cap_add adds the capability", _cl0011),
    ("CL-0013", "host bind mount exposes host path", _cl0013),
    (
        "CL-0013",
        "premise: /dev bind is device-cgroup gated, unlike --device",
        _cl0013_dev_bind_is_gated,
    ),
    ("CL-0016", "device exposes a host device", _cl0016),
    ("CL-0016", "premise: raw host-disk read at default caps", _cl0016_raw_disk),
    (
        "CL-0016",
        "premise: long-syntax /dev/block/<maj>:<min> source reads the host disk",
        _cl0016_dev_block,
    ),
    (
        "CL-0016",
        "premise: long-syntax /dev/char/<maj>:<min> sources grant the flagged nodes",
        _cl0016_dev_char,
    ),
    (
        "CL-0016",
        "premise: device_cgroup_rules + default MKNOD reads the host disk",
        _cl0016_cgroup_rule,
    ),
    (
        "CL-0016",
        "premise: MKNOD drop and 'm' leave a rule inert; a /dev bind does not",
        _cl0016_cgroup_rule_gates,
    ),
    (
        "CL-0016",
        "premise: a c cgroup rule plus mknod opens kmsg and loop-control",
        _cl0016_cgroup_char,
    ),
    (
        "CL-0016",
        "premise: /dev/disk and /dev/mapper directories grant no disk",
        _cl0016_symlink_dirs_grant_no_disk,
    ),
    ("CL-0017", "shared propagation is observable", _cl0017),
    ("CL-0018", "explicit user maps to that uid", _cl0018),
    ("CL-0022", "tmpfs noexec by default; :exec removes it", _cl0022),
    ("CL-0022", "premise: :dev grants nothing (cgroup refuses)", _cl0022_dev_inert),
    # CL-0006 symptom-table mappings — one per row of the rule doc's table.
    ("CL-0006", "map: chown -> CHOWN", _t_chown),
    ("CL-0006", "map: chmod on foreign-owned -> FOWNER", _t_fowner),
    ("CL-0006", "map: user switch -> SETUID+SETGID", _t_setuid_setgid),
    ("CL-0006", "map: hardened low-port bind -> NET_BIND_SERVICE", _t_net_bind_service),
    ("CL-0006", "map: raw-socket ping -> NET_RAW", _t_net_raw),
    ("CL-0006", "map: mknod -> MKNOD", _t_mknod),
    ("CL-0006", "map: route change -> NET_ADMIN", _t_net_admin),
    ("CL-0006", "map: renice -> SYS_NICE", _t_sys_nice),
    ("CL-0006", "map: set clock -> SYS_TIME", _t_sys_time),
    ("CL-0006", "map: cross-uid signal -> KILL", _t_kill),
    ("CL-0006", "map: mlockall -> IPC_LOCK", _t_ipc_lock),
    ("CL-0029", "SCHED_FIFO on host CPUs needs SYS_NICE", _cl0029_sys_nice),
    ("CL-0029", "write lease on an unowned file needs LEASE", _cl0029_lease),
    ("CL-0030", "host kernel ring buffer needs SYSLOG", _cl0030_syslog),
    # CL-0007 symptom-table mappings — one per row of the rule doc's table.
    ("CL-0007", "map: touch EROFS -> tmpfs", _t7_touch_tmpfs),
    ("CL-0007", "map: mkdir EROFS -> tmpfs", _t7_mkdir_tmpfs),
    ("CL-0007", "map: masked ENOENT -> tmpfs mountpoint", _t7_tmpfs_creates_mountpoint),
    ("CL-0007", "premise: named volume writable under read_only", _t7_volume_writable),
    ("CL-0007", "map: config rewrite EROFS -> named volume", _t7_config_rewrite),
    # Quoted refusals whose remedy is host-dependent: the wording only.
    ("CL-0024", "wording: mount refused at default caps", _t24_mount_refused),
    ("CL-0024", "wording: unshare refused at default caps", _t24_unshare_refused),
    (
        "CL-0010",
        "wording: sethostname refused under uts: host",
        _t10_sethostname_refused,
    ),
    ("CL-0027", "map: group_add reads a group-readable file", _t27_group_read),
    # CL-0018 / CL-0022 symptom-table mappings (#479).
    ("CL-0022", "map: exec from noexec tmpfs", _t22_exec_tmpfs),
    ("CL-0018", "map: non-root write to root-owned path", _t18_rootfs_write),
    ("CL-0018", "premise: tmpfs inherits image-dir ownership", _t18_tmpfs_inherits),
    ("CL-0018", "premise: named-volume initial ownership", _t18_volume_ownership),
    # Premises for rules that land later in this release train.
    (
        "CL-0025",
        "premise: rw /proc bind makes core_pattern writable",
        _cl0025_core_pattern,
    ),
    (
        "CL-0025",
        "premise: rw /usr bind plants a root-owned executable on root's PATH",
        _cl0025_exec_tree,
    ),
    (
        "CL-0025",
        "premise: rw /lib/modules bind plants a file where the host loads modules",
        _cl0025_module_tree,
    ),
    (
        "CL-0025",
        "premise: the last ro/rw token of a short-syntax mode decides the mount",
        _cl0025_short_mode_tokens,
    ),
    (
        "CL-0001",
        "premise: a secrets: file: socket is a live read-only bind",
        _cl0001_secret_socket,
    ),
    (
        "CL-0001",
        "premise: a non-root uid reaches the socket only through its group",
        _cl0001_nonroot_socket,
    ),
    (
        "CL-0001",
        "premise: a bound system bus socket reaches the host's systemd as uid 0",
        _cl0001_dbus_bus,
    ),
    (
        "CL-0031",
        "premise: use_api_socket mounts the socket rw and copies the user's logins",
        _cl0031_api_socket,
    ),
    (
        "engine",
        "premise: hooks and jobs deploy as ADR-040 grades them",
        _hook_units,
    ),
    ("CL-0026", "premise: memory and cpu are unbounded by default", _cl0026),
    ("CL-0027", "premise: SYS_PTRACE traces a different-uid process", _t_sys_ptrace),
    (
        "CL-0028",
        "premise: PERFMON opens system-wide perf, nothing without it",
        _t_perfmon,
    ),
    (
        "CL-0027",
        "premise: DAC_READ_SEARCH bypasses an in-container read check",
        _t_dac_read_search,
    ),
    # CL-0003 symptom mappings.
    ("CL-0003", "map: setuid bit inert (and silent) under nnp", _t3_setuid_inert),
    ("CL-0003", "premise: root privilege-drop unaffected by nnp", _t3_drop_unaffected),
]


def _docker_available() -> bool:
    """Report whether a working Docker is reachable. Handles both the
    daemon-down case (non-zero exit) and the not-installed case (the bare
    ``subprocess.run`` would otherwise raise FileNotFoundError and crash)."""
    try:
        proc = subprocess.run(["docker", "version"], capture_output=True)
    except FileNotFoundError:
        return False
    return proc.returncode == 0


def main() -> int:
    if not _docker_available():
        # A silent skip (the old one-line message) let a contributor without
        # Docker believe the premises were validated when they weren't — the gap
        # would surface only in CI. Make the skip unmissable, and let a caller
        # who *requires* the check demand it via CL_REQUIRE_DOCKER=1 (#378).
        bar = "!" * 70
        for line in (
            "",
            bar,
            "!! rule-premise validation SKIPPED — Docker is not available.",
            "!! The rules' runtime premises were NOT checked against a live",
            "!! container, so a drifted premise passes here and surfaces only in",
            "!! CI (the rule-premises job, which has Docker).",
            "!! Set CL_REQUIRE_DOCKER=1 to treat this skip as a hard failure.",
            bar,
            "",
        ):
            print(line, file=sys.stderr)
        return 1 if os.environ.get("CL_REQUIRE_DOCKER") == "1" else 0

    # Pre-pull the pinned images so a registry failure (network outage, Docker
    # Hub rate limit) fails loudly HERE as infrastructure, instead of surfacing
    # inside a check's 90s timeout and being misread as premise drift.
    for image in (IMAGE, PY_IMAGE):
        pull = subprocess.run(
            ["docker", "pull", "-q", image],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if pull.returncode != 0:
            print(
                f"IMAGE PULL FAILED (infrastructure, not premise drift): {image}\n"
                f"{pull.stderr.strip()}",
                file=sys.stderr,
            )
            return 1

    departures, opts = _posture()
    if departures:
        print(f"  [WARN] posture  NOT at Docker defaults — {opts}")
        for what, expected, observed in departures:
            print(f"          · {what}")
            print(f"              expected: {expected}")
            print(f"              observed: {observed}")
        print(
            "\n"
            "POSTURE DEPARTS FROM DOCKER'S DEFAULTS — this run is NOT\n"
            "authoritative, and exits non-zero for that reason alone.\n"
            "\n"
            "The checks below still run, and most do not depend on the setting\n"
            "that departed. But rules are grounded against rootful Docker Engine\n"
            "at default configuration (ADR-020), so a premise measured here\n"
            "cannot be cited as evidence for one — and a check that *does*\n"
            "depend on the departed setting will report a confident, wrong\n"
            "answer rather than an error. Read the results; do not ground on\n"
            "them.\n"
            "\n"
            "For an authoritative run, use a host at Docker's defaults, or\n"
            "push the branch and read the `rule-premises` job, which does.\n"
            "\n"
            "This says nothing about the security of any deployment. It is about\n"
            "where the *measurement* was taken. compose-lint never sees the\n"
            "daemon a compose file will eventually run on (ADR-020), and this\n"
            "check does not pretend otherwise.",
            file=sys.stderr,
        )
    else:
        print(f"  [PASS] posture  daemon is at Docker defaults — {opts}")
    print(
        f"  [NOTE] logins   host Docker config: {_host_registry_logins()}. "
        "CL-0031 runs on a fixture config and copies none of them."
    )

    failures = []
    skipped = []
    for rule_id, label, check in CHECKS:
        try:
            ok, detail = check()
        except Exception as exc:  # noqa: BLE001 - a crashed check is a failure
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        mark = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        print(f"  [{mark}] {rule_id}  {label}\n          {detail}")
        if ok is None:
            # Not measurable here: the posture that would prove the premise is
            # absent from this host. Reported, and counted against the run's
            # authority below, but not a failure — "this host cannot ground
            # this premise" is not "the premise is wrong".
            skipped.append(f"{rule_id} ({label})")
        elif not ok:
            # Include the label: 12 rows share rule_id CL-0006, and a bare
            # "CL-0006, CL-0006" summary hides which mapping broke.
            failures.append(f"{rule_id} ({label})")

    print()
    print(f"not runtime-testable (grounded by source): {', '.join(_NON_RUNTIME)}")
    if skipped:
        print(f"not measurable on this host: {', '.join(skipped)}")
    if failures:
        print(f"RESULT: FAIL ({len(failures)}): {', '.join(failures)}")
        return 1
    if skipped:
        # Same standing as a posture departure: the run proved everything it
        # could, and cannot ground what it skipped.
        print(
            f"RESULT: NOT AUTHORITATIVE — {len(CHECKS) - len(skipped)} premises "
            f"held and none failed, but {len(skipped)} could not be measured on "
            "this host, so this run cannot ground them."
        )
        return 1
    if departures:
        print(
            f"RESULT: NOT AUTHORITATIVE — {len(CHECKS)} premises ran and none "
            "failed, but the daemon is not at Docker's defaults, so this run "
            "cannot ground a rule. See the posture note above."
        )
        return 1
    print(f"RESULT: PASS ({len(CHECKS)} premises validated)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
