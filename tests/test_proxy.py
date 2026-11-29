"""Tests for chisel SOCKS5 proxy."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch, mock_open

import pytest
from click.testing import CliRunner

from winbox.config import Config
from winbox.proxy import server_pidfile
from winbox.vm import GuestAgentError


@pytest.fixture
def cfg(tmp_path):
    c = Config(winbox_dir=tmp_path / ".winbox")
    c.winbox_dir.mkdir(parents=True)
    c.shared_dir.mkdir(parents=True)
    return c


def _proc(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


# ─── find_chisel ─────────────────────────────────────────────────────────


class TestFindChisel:
    def test_found(self):
        from winbox.proxy.server import find_chisel
        with patch("shutil.which", return_value="/usr/bin/chisel"):
            assert find_chisel() == "/usr/bin/chisel"

    def test_missing(self):
        from winbox.proxy.server import find_chisel, ChiselNotFound
        with patch("shutil.which", return_value=None):
            with pytest.raises(ChiselNotFound):
                find_chisel()


# ─── server lifecycle ────────────────────────────────────────────────────


class TestServerLifecycle:
    def test_read_pidfile_missing(self, cfg):
        from winbox.proxy.server import _read_pidfile
        assert _read_pidfile(cfg) is None

    def test_read_pidfile_valid(self, cfg):
        from winbox.proxy.server import _read_pidfile
        pf = server_pidfile(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        assert _read_pidfile(cfg) == 12345

    def test_is_running_no_pidfile(self, cfg):
        from winbox.proxy.server import is_running
        assert is_running(cfg) is None

    def test_is_running_live(self, cfg):
        from winbox.proxy import server
        pf = server_pidfile(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        with patch.object(server, "_pid_alive", return_value=True), \
             patch.object(server, "_is_chisel_proc", return_value=True):
            assert server.is_running(cfg) == 12345

    def test_is_running_stale(self, cfg):
        from winbox.proxy import server
        pf = server_pidfile(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("99999\n")
        with patch.object(server, "_pid_alive", return_value=False):
            assert server.is_running(cfg) is None
        assert not pf.exists()

    def test_stop_no_pidfile(self, cfg):
        from winbox.proxy.server import stop
        assert stop(cfg) is False

    def test_stop_live(self, cfg):
        from winbox.proxy import server
        pf = server_pidfile(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        killed = []
        with patch.object(server, "_pid_alive", side_effect=[True, True, False]), \
             patch.object(server, "_is_chisel_proc", return_value=True), \
             patch("os.kill", side_effect=lambda pid, sig: killed.append((pid, sig))):
            assert server.stop(cfg) is True
        assert (12345, 15) in killed
        assert not pf.exists()


# ─── CLI ─────────────────────────────────────────────────────────────────


class TestCliUp:
    def test_success(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec.return_value = MagicMock(stdout="OK")
        mock_env.exec_argv_detached.return_value = 1
        with patch("winbox.proxy.server.find_chisel", return_value="/usr/bin/chisel"), \
             patch("winbox.proxy.server.start", return_value=99), \
             patch("winbox.cli.proxy.time.sleep"):
            result = runner.invoke(cli, ["proxy", "up"])
        assert result.exit_code == 0
        assert "SOCKS5" in result.output or "1080" in result.output
        mock_env.exec_argv_detached.assert_called_once()

    def test_chisel_not_found(self, mock_env):
        from winbox.cli import cli
        from winbox.proxy.server import ChiselNotFound
        runner = CliRunner()
        with patch("winbox.proxy.server.find_chisel", side_effect=ChiselNotFound("not found")):
            result = runner.invoke(cli, ["proxy", "up"])
        assert result.exit_code != 0


class TestCliDown:
    def test_success(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec.return_value = MagicMock(stdout="")
        with patch("winbox.proxy.server.stop", return_value=True):
            result = runner.invoke(cli, ["proxy", "down"])
        assert result.exit_code == 0
        assert "stopped" in result.output.lower()


class TestCliStatus:
    def test_running(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec.return_value = MagicMock(stdout='"chisel.exe","1234"')
        with patch("winbox.proxy.server.is_running", return_value=99):
            result = runner.invoke(cli, ["proxy", "status"])
        assert result.exit_code == 0
        assert "99" in result.output

    def test_not_running(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        with patch("winbox.proxy.server.is_running", return_value=None):
            result = runner.invoke(cli, ["proxy", "status"])
        assert result.exit_code == 0
        assert "not active" in result.output.lower()


# ─── MCP tools ───────────────────────────────────────────────────────────


class TestMcpProxyUp:
    def test_success(self, cfg):
        from winbox.mcp._proxy import proxy_up
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="OK")
        ga.exec_argv_detached.return_value = 1
        with patch("winbox.mcp._proxy._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.proxy.server.find_chisel", return_value="/usr/bin/chisel"), \
             patch("winbox.proxy.server.start", return_value=99), \
             patch("winbox.mcp._proxy.time.sleep"):
            result = json.loads(proxy_up())
        assert result["status"] == "proxy_up"
        assert result["server_pid"] == 99
        assert "1080" in result["socks"]

    def test_chisel_not_found(self, cfg):
        from winbox.mcp._proxy import proxy_up
        from winbox.proxy.server import ChiselNotFound
        with patch("winbox.mcp._proxy._ensure_vm_ready", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.proxy.server.find_chisel", side_effect=ChiselNotFound("nope")):
            result = proxy_up()
        assert "error" in result


class TestMcpProxyDown:
    def test_success(self, cfg):
        from winbox.mcp._proxy import proxy_down
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="")
        with patch("winbox.mcp._proxy._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.proxy.server.stop", return_value=True):
            result = json.loads(proxy_down())
        assert result["status"] == "proxy_down"


class TestMcpProxyStatus:
    def test_running(self, cfg):
        from winbox.mcp._proxy import proxy_status
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout='"chisel.exe","5528"')
        with patch("winbox.mcp._proxy._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.proxy.server.is_running", return_value=99):
            result = json.loads(proxy_status())
        assert result["server_running"] is True
        assert result["client_running"] is True

    def test_not_running(self, cfg):
        from winbox.mcp._proxy import proxy_status
        with patch("winbox.mcp._proxy._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.proxy.server.is_running", return_value=None):
            result = json.loads(proxy_status())
        assert result["server_running"] is False


# ─── CLI proxy down — negative ──────────────────────────────────────────


class TestCliDownNotRunning:
    def test_server_not_running(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        with patch("winbox.proxy.server.stop", return_value=False):
            result = runner.invoke(cli, ["proxy", "down"])
        assert result.exit_code == 0
        assert "not running" in result.output.lower()


# ─── MCP proxy_down — negative ──────────────────────────────────────────


class TestMcpProxyDownNotRunning:
    def test_server_not_running(self, cfg):
        from winbox.mcp._proxy import proxy_down
        ga = MagicMock()
        ga.exec.side_effect = GuestAgentError("VM unreachable")
        with patch("winbox.mcp._proxy._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.proxy.server.stop", return_value=False):
            result = json.loads(proxy_down())
        assert result["status"] == "proxy_down"
        assert "not running" in result["details"][1].lower() or "not running" in str(result["details"]).lower()
        assert any("not running" in d or "unreachable" in d for d in result["details"])


# ─── _find_chisel_exe ───────────────────────────────────────────────────


class TestFindChiselExe:
    def test_found_at_candidate(self):
        from winbox.cli.proxy import _find_chisel_exe
        from pathlib import Path
        # Mock Path.exists to return True for the first candidate (/tmp/chisel.exe)
        orig_exists = Path.exists
        def patched_exists(self):
            if str(self) == "/tmp/chisel.exe":
                return True
            return False
        with patch.object(Path, "exists", patched_exists):
            result = _find_chisel_exe()
        assert result == Path("/tmp/chisel.exe")

    def test_not_found(self):
        from winbox.cli.proxy import _find_chisel_exe
        from pathlib import Path
        with patch.object(Path, "exists", return_value=False):
            assert _find_chisel_exe() is None
