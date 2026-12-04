"""Host-side chisel server lifecycle management."""

from __future__ import annotations

import fcntl
import os
import shutil
import signal
import subprocess
import time
from typing import TYPE_CHECKING

from winbox.proxy import proxy_dir, server_pidfile

if TYPE_CHECKING:
    from winbox.config import Config


class ChiselNotFound(RuntimeError):
    pass


class ChiselError(RuntimeError):
    pass


def find_chisel() -> str:
    path = shutil.which("chisel")
    if path:
        return path
    raise ChiselNotFound(
        "chisel not found on PATH. "
        "Install it (go install or release binary) and ensure it is on PATH."
    )


def _read_pidfile(cfg: Config) -> int | None:
    pf = server_pidfile(cfg)
    if not pf.exists():
        return None
    try:
        text = pf.read_text().strip()
    except OSError:
        return None
    if not text or not text.split()[0].isdigit():
        return None
    return int(text.split()[0])


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _is_chisel_proc(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
    except OSError:
        return False
    return "chisel" in cmd and "server" in cmd


def _write_pidfile(cfg: Config, pid: int) -> None:
    pf = server_pidfile(cfg)
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(f"{pid}\n")


def is_running(cfg: Config) -> int | None:
    """Return live chisel server PID, or None. Cleans stale pidfile."""
    pid = _read_pidfile(cfg)
    if pid is None:
        return None
    if _pid_alive(pid) and _is_chisel_proc(pid):
        return pid
    try:
        server_pidfile(cfg).unlink()
    except OSError:
        pass
    return None


def start(cfg: Config, port: int) -> int:
    """Start chisel server in reverse mode. Returns PID."""
    if not (1 <= port <= 65535):
        raise ValueError(f"port must be 1-65535, got {port}")

    pdir = proxy_dir(cfg)
    pdir.mkdir(parents=True, exist_ok=True)
    lockfile = pdir / "start.lock"

    lock_fd = open(lockfile, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock_fd.close()
        raise ChiselError("another proxy start is in progress")

    try:
        existing = is_running(cfg)
        if existing:
            return existing

        chisel_bin = find_chisel()
        log_fh = open(pdir / "chisel-server.log", "w")
        try:
            proc = subprocess.Popen(
                [chisel_bin, "server", "--reverse", "--port", str(port)],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        time.sleep(1.0)
        if proc.poll() is not None:
            raise ChiselError(
                f"chisel server exited immediately (code {proc.returncode}). "
                f"Check {pdir / 'chisel-server.log'}"
            )

        _write_pidfile(cfg, proc.pid)
        return proc.pid
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_fd.close()


def stop(cfg: Config, *, timeout: float = 5.0) -> bool:
    """Stop the chisel server. Returns True if a process was signalled."""
    pid = _read_pidfile(cfg)
    pf = server_pidfile(cfg)
    if pid is None:
        return False
    if not _pid_alive(pid) or not _is_chisel_proc(pid):
        try:
            pf.unlink()
        except OSError:
            pass
        return False

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pid = None

    deadline = time.time() + timeout
    while pid is not None and time.time() < deadline:
        if not _pid_alive(pid):
            break
        time.sleep(0.1)
    else:
        if pid is not None and _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    try:
        pf.unlink()
    except OSError:
        pass
    return True
