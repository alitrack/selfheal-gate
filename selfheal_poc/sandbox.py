"""OS-level sandbox backends for the verify subprocess.

``bwrap`` (bubblewrap) is the strong backend: a minimal read-only root, only
the repo and the run's workdir visible, no network, a private PID/IPC/UTS
namespace, and no capabilities. The older ``unshare --net`` backend isolates
the network but not the filesystem; it is no longer enough for strict mode.
``none`` is an explicit demo backend.

Detection is lazy and cached. ``run_verify`` wraps its argv with the detected
backend; the orchestrator records the backend in the evidence so an approval
cannot silently claim isolation that was not there.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass


class SandboxUnavailable(RuntimeError):
    """Strict mode was requested but the host cannot provide the required isolation."""


@dataclass(frozen=True)
class Sandbox:
    name: str
    network_isolated: bool
    filesystem_isolated: bool = False

    def wrap(self, argv: list[str], workdir: str | None = None) -> list[str]:
        return list(argv)

    def sandbox_workdir(self, host_workdir: str) -> str:
        """Path the child sees for the run's workdir."""
        return host_workdir


class NoSandbox(Sandbox):
    def __init__(self) -> None:
        super().__init__(name="none", network_isolated=False)


class UnshareNetSandbox(Sandbox):
    """Network namespace with a user namespace; no filesystem confinement."""

    def __init__(self) -> None:
        super().__init__(name="unshare-net-user", network_isolated=True)

    def wrap(self, argv: list[str], workdir: str | None = None) -> list[str]:
        return ["unshare", "--net", "--map-root-user", "--", *argv]


@dataclass(frozen=True)
class BwrapSandbox(Sandbox):
    """Minimal root + network namespace + private workdir via bubblewrap."""

    repo_root: str = ""
    bwrap_path: str = ""
    name: str = "bwrap"
    network_isolated: bool = True
    filesystem_isolated: bool = True

    def wrap(self, argv: list[str], workdir: str | None = None) -> list[str]:
        if not workdir:
            raise ValueError("bwrap requires a workdir")
        # Set NPROC inside the namespace: setting it on bwrap itself can make
        # its own clone() fail on a busy host (the limit is per-UID).
        launcher = [
            sys.executable,
            "-c",
            "import os,resource,sys; "
            "resource.setrlimit(resource.RLIMIT_NPROC,(256,256)); "
            "os.execv(sys.argv[1], sys.argv[1:])",
        ]
        return [*_bwrap_args(self.repo_root, workdir, self.bwrap_path), "--", *launcher, *argv]

    def sandbox_workdir(self, host_workdir: str) -> str:
        return "/work"


def _bwrap_args(repo_root: str, workdir: str, bwrap_path: str = "") -> list[str]:
    args = [
        bwrap_path or shutil.which("bwrap") or "bwrap",
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop",
        "ALL",
        "--clearenv",
    ]
    for path in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        if os.path.exists(path):
            args += ["--ro-bind", path, path]
    for path in (
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/localtime",
    ):
        if os.path.exists(path):
            args += ["--ro-bind", path, path]

    parent = os.path.dirname(repo_root)
    current = ""
    for part in parent.strip("/").split("/"):
        if not part:
            continue
        current += "/" + part
        args += ["--dir", current]
    args += ["--ro-bind", repo_root, repo_root]

    args += ["--bind", workdir, "/work", "--chdir", "/work"]
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    args += [
        "--setenv",
        "PATH",
        f"{os.path.dirname(sys.executable)}:/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/work",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "LANG",
        "C.UTF-8",
    ]
    return args


def _probe(argv: list[str]) -> bool:
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def _probe_bwrap(repo_root: str, bwrap_path: str) -> bool:
    if not bwrap_path:
        return False
    work = tempfile.mkdtemp(prefix="selfheal-bwrap-probe-")
    try:
        return _probe(BwrapSandbox(repo_root=repo_root, bwrap_path=bwrap_path).wrap(["/bin/true"], work))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _repo_root() -> str:
    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def detect() -> Sandbox:
    forced = os.environ.get("SELFHEAL_SANDBOX", "").strip().lower()
    repo = _repo_root()
    found = shutil.which("bwrap")
    bwrap_path = os.path.abspath(found) if found else ""
    if forced == "none":
        return NoSandbox()
    if forced == "bwrap":
        if _probe_bwrap(repo, bwrap_path):
            return BwrapSandbox(repo_root=repo, bwrap_path=bwrap_path)
        raise SandboxUnavailable("SELFHEAL_SANDBOX=bwrap but bwrap cannot run here")
    if forced == "unshare":
        if shutil.which("unshare") and _probe(["unshare", "--net", "--map-root-user", "--", "true"]):
            return UnshareNetSandbox()
        raise SandboxUnavailable("SELFHEAL_SANDBOX=unshare but unshare cannot run here")
    if forced:
        raise SandboxUnavailable(f"unknown SELFHEAL_SANDBOX={forced!r}")
    if _probe_bwrap(repo, bwrap_path):
        return BwrapSandbox(repo_root=repo, bwrap_path=bwrap_path)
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
