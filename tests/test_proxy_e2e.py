"""Live e2e tests for chisel SOCKS5 proxy.

Run explicitly:

    pytest -m integration tests/test_proxy_e2e.py -v

Requires chisel on host PATH and a running winbox VM.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import time
from unittest import mock

import pytest

from winbox.config import Config
from winbox.vm import VM, GuestAgent, VMState
from winbox.proxy import DEFAULT_PORT, DEFAULT_SOCKS_PORT
from winbox.proxy.server import ChiselError, ChiselNotFound

pytestmark = pytest.mark.integration

_HAS_CHISEL = shutil.which("chisel") is not None


def _skip_no_chisel():
    if not _HAS_CHISEL:
        pytest.skip("chisel not on PATH")


@pytest.fixture(scope="module")
def cfg() -> Config:
    return Config.load()


@pytest.fixture(scope="module")
def vm(cfg) -> VM:
    v = VM(cfg)
    if v.state() == VMState.NOT_FOUND:
        pytest.skip("winbox VM not found")
    if v.state() != VMState.RUNNING:
        pytest.skip("VM must be running")
    return v


@pytest.fixture(scope="module")
def ga(cfg, vm) -> GuestAgent:
    g = GuestAgent(cfg)
    if not g.ping():
        pytest.skip("guest agent not responding")
    return g


@pytest.fixture(autouse=True)
def _cleanup(cfg, ga):
    yield
    from winbox.proxy import server
    if server.is_running(cfg):
        server.stop(cfg)
    try:
        ga.exec('taskkill /im chisel.exe /f 2>nul', timeout=10)
    except Exception:
        pass
    time.sleep(0.5)


def _port_open(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(("127.0.0.1", port))
        s.close()
        return True
    except (ConnectionRefusedError, OSError):
        return False


class TestServerStartStop:
    def test_start_and_stop(self, cfg):
        _skip_no_chisel()
        from winbox.proxy import server

        pid = server.start(cfg, DEFAULT_PORT)
        assert pid > 0
        assert server.is_running(cfg) == pid
        time.sleep(1)
        assert _port_open(DEFAULT_PORT)

        assert server.stop(cfg) is True
        assert server.is_running(cfg) is None
        time.sleep(1)
        assert not _port_open(DEFAULT_PORT)

    def test_start_idempotent(self, cfg):
        _skip_no_chisel()
        from winbox.proxy import server

        pid1 = server.start(cfg, DEFAULT_PORT)
        pid2 = server.start(cfg, DEFAULT_PORT)
        assert pid1 == pid2
        server.stop(cfg)


class TestServerNegatives:
    def test_start_port_conflict(self, cfg):
        _skip_no_chisel()
        from winbox.proxy import server

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("0.0.0.0", DEFAULT_PORT))
        blocker.listen(1)
        try:
            with pytest.raises(ChiselError):
                server.start(cfg, DEFAULT_PORT)
            assert server.is_running(cfg) is None
        finally:
            blocker.close()

    def test_stop_when_not_running(self, cfg):
        from winbox.proxy import server

        assert server.stop(cfg) is False

    def test_chisel_not_on_path(self, cfg):
        from winbox.proxy import server

        with mock.patch("winbox.proxy.server.shutil.which", return_value=None):
            with pytest.raises(ChiselNotFound):
                server.start(cfg, DEFAULT_PORT)


class TestFullCycle:
    def test_up_and_down(self, cfg, ga):
        _skip_no_chisel()
        from winbox.proxy import server, CHISEL_VM_PATH

        # Start server
        pid = server.start(cfg, DEFAULT_PORT)
        assert pid > 0

        # Upload chisel.exe if needed
        check = ga.exec(f'if exist "{CHISEL_VM_PATH}" (echo OK) else (echo MISSING)', timeout=10)
        if "MISSING" in check.stdout:
            from winbox.cli.proxy import _find_chisel_exe
            chisel_src = _find_chisel_exe()
            if not chisel_src:
                pytest.skip("chisel.exe not found on host")
            import shutil as _shutil
            dest = cfg.shared_dir / "chisel.exe"
            cfg.shared_dir.mkdir(parents=True, exist_ok=True)
            _shutil.copy2(chisel_src, dest)
            ga.exec(f'copy Z:\\chisel.exe {CHISEL_VM_PATH}', timeout=30)

        # Start client
        ga.exec_argv_detached(
            CHISEL_VM_PATH,
            ["client", f"{cfg.host_ip}:{DEFAULT_PORT}", f"R:{DEFAULT_SOCKS_PORT}:socks"],
        )
        time.sleep(3)

        # Verify SOCKS port
        assert _port_open(DEFAULT_SOCKS_PORT), "SOCKS port not listening"

        # Cleanup
        ga.exec('taskkill /im chisel.exe /f 2>nul', timeout=10)
        server.stop(cfg)
        time.sleep(1)
        assert not _port_open(DEFAULT_SOCKS_PORT)
