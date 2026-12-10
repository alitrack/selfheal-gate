"""OS-level sandbox backends for the verify subprocess.

The PoC's first sandbox was ``python -I`` plus rlimits: useful for resource
limits, not a security boundary. This module adds a network namespace when the
host supports one, and reports honestly when it does not.

Detection is lazy and cached. ``run_verify`` wraps its argv with the detected
backend; the orchestrator records the backend in the evidence so an approval
cannot silently claim isolation that was not there.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


class SandboxUnavailable(RuntimeError):
    """Strict mode was requested but the host cannot provide network isolation."""


@dataclass(frozen=True)
class Sandbox:
    name: str
    network_isolated: bool
    filesystem_isolated: bool = False

    def wrap(self, argv: list[str]) -> list[str]:
        return list(argv)


class NoSandbox(Sandbox):
    def __init__(self) -> None:
        super().__init__(name="none", network_isolated=False)


class UnshareNetSandbox(Sandbox):
    """Network namespace with a user namespace, so no root is required.

    The child gets its own loopback and no route to the host; host loopback
    services are not reachable from inside the namespace.
    """

    def __init__(self) -> None:
        super().__init__(name="unshare-net-user", network_isolated=True)

    def wrap(self, argv: list[str]) -> list[str]:
        return ["unshare", "--net", "--map-root-user", "--", *argv]


def _probe(argv: list[str]) -> bool:
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def detect() -> Sandbox:
    forced = os.environ.get("SELFHEAL_SANDBOX", "").strip().lower()
    if forced == "none":
        return NoSandbox()
    if forced not in ("", "unshare", "auto"):
        raise SandboxUnavailable(f"unknown SELFHEAL_SANDBOX={forced!r}")
    if shutil.which("unshare") and _probe(["unshare", "--net", "--map-root-user", "--", "true"]):
        return UnshareNetSandbox()
    return NoSandbox()


_CACHED: Sandbox | None = None


def sandbox() -> Sandbox:
    global _CACHED
    if _CACHED is None:
        _CACHED = detect()
    return _CACHED


def reset_for_tests() -> None:
    global _CACHED
    _CACHED = None
