"""Tests for VM performance tuning (animations/visual effects)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from winbox.config import Config
from winbox.vm.guest import GuestAgentError


@pytest.fixture
def cfg(tmp_path):
    c = Config(winbox_dir=tmp_path / ".winbox")
    c.winbox_dir.mkdir(parents=True)
    return c


def _exec_result(stdout="", stderr="", exitcode=0):
    return MagicMock(stdout=stdout, stderr=stderr, exitcode=exitcode)


# ─── CLI disable ─────────────────────────────────────────────────────────


class TestCliDisable:
    def test_success(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.return_value = _exec_result(stdout="OK\n")
        result = runner.invoke(cli, ["perf", "disable"])
        assert result.exit_code == 0
        assert "disabled" in result.output.lower() or "performance" in result.output.lower()
        mock_env.exec_powershell.assert_called_once()
        script = mock_env.exec_powershell.call_args[0][0]
        assert "VisualFXSetting" in script
        assert "TaskbarAnimations" in script
        assert "Stop-Process" in script

    def test_guest_error(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.side_effect = GuestAgentError("timeout")
        result = runner.invoke(cli, ["perf", "disable"])
        assert result.exit_code != 0


# ─── CLI enable ──────────────────────────────────────────────────────────


class TestCliEnable:
    def test_success(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.return_value = _exec_result(stdout="OK\n")
        result = runner.invoke(cli, ["perf", "enable"])
        assert result.exit_code == 0
        assert "restored" in result.output.lower() or "defaults" in result.output.lower()
        script = mock_env.exec_powershell.call_args[0][0]
        assert "VisualFXSetting" in script
        assert "Value 1" in script


# ─── CLI status ──────────────────────────────────────────────────────────


class TestCliStatus:
    def test_status_output(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.return_value = _exec_result(
            stdout="VisualFXSetting=2\nTaskbarAnimations=0x0\nMenuShowDelay=0\n"
                   "EnableTransparency=0\nAllowCortana=0\n"
                   "UserPreferencesMask=90-12-03-80-10-00-00-00\n"
        )
        result = runner.invoke(cli, ["perf", "status"])
        assert result.exit_code == 0
        assert "best performance" in result.output
        assert "off" in result.output


# ─── parse_status ────────────────────────────────────────────────────────


class TestParseStatus:
    def test_parse(self):
        from winbox.cli.perf import _parse_status
        out = "VisualFXSetting=2\nTaskbarAnimations=0x0\nMenuShowDelay=0\n"
        info = _parse_status(out)
        assert info["VisualFXSetting"] == "2"
        assert info["TaskbarAnimations"] == "0x0"
        assert info["MenuShowDelay"] == "0"

    def test_parse_empty(self):
        from winbox.cli.perf import _parse_status
        assert _parse_status("") == {}

    def test_parse_junk(self):
        from winbox.cli.perf import _parse_status
        assert _parse_status("no equals here\n") == {}


# ─── MCP disable ────────────────────────────────────────────────────────


class TestMcpDisable:
    def test_success(self, cfg):
        from winbox.mcp._perf import perf_disable
        ga = MagicMock()
        ga.exec_powershell.return_value = _exec_result(stdout="OK\n")
        with patch("winbox.mcp._perf._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)):
            result = json.loads(perf_disable())
        assert result["status"] == "disabled"

    def test_guest_error(self, cfg):
        from winbox.mcp._perf import perf_disable
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("timeout")
        with patch("winbox.mcp._perf._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)):
            result = perf_disable()
        assert "error" in result


# ─── MCP enable ──────────────────────────────────────────────────────────


class TestMcpEnable:
    def test_success(self, cfg):
        from winbox.mcp._perf import perf_enable
        ga = MagicMock()
        ga.exec_powershell.return_value = _exec_result(stdout="OK\n")
        with patch("winbox.mcp._perf._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)):
            result = json.loads(perf_enable())
        assert result["status"] == "enabled"


# ─── MCP status ──────────────────────────────────────────────────────────


class TestMcpStatus:
    def test_success(self, cfg):
        from winbox.mcp._perf import perf_status
        ga = MagicMock()
        ga.exec_powershell.return_value = _exec_result(
            stdout="VisualFXSetting=2\nMenuShowDelay=0\nEnableTransparency=0\n"
        )
        with patch("winbox.mcp._perf._get_state", return_value=(cfg, MagicMock(), ga)):
            result = json.loads(perf_status())
        assert result["VisualFXSetting"] == "2"
        assert result["EnableTransparency"] == "0"

    def test_guest_error(self, cfg):
        from winbox.mcp._perf import perf_status
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("dead")
        with patch("winbox.mcp._perf._get_state", return_value=(cfg, MagicMock(), ga)):
            result = perf_status()
        assert "error" in result


# ─── script content ─────────────────────────────────────────────────────


class TestScriptContent:
    def test_disable_script_has_all_keys(self):
        from winbox.cli.perf import _DISABLE_PS
        assert "VisualFXSetting" in _DISABLE_PS
        assert "TaskbarAnimations" in _DISABLE_PS
        assert "MinAnimate" in _DISABLE_PS
        assert "MenuShowDelay" in _DISABLE_PS
        assert "DragFullWindows" in _DISABLE_PS
        assert "EnableTransparency" in _DISABLE_PS
        assert "AllowCortana" in _DISABLE_PS
        assert "UserPreferencesMask" in _DISABLE_PS
        assert "Stop-Process" in _DISABLE_PS

    def test_enable_script_restores_defaults(self):
        from winbox.cli.perf import _ENABLE_PS
        assert "Value 1" in _ENABLE_PS  # VisualFXSetting
        assert '"400"' in _ENABLE_PS  # MenuShowDelay
        assert "0x9E" in _ENABLE_PS  # UserPreferencesMask first byte


# ─── CLI enable negative ────────────────────────────────────────────────


class TestCliEnableNegative:
    def test_guest_error(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.side_effect = GuestAgentError("timeout")
        result = runner.invoke(cli, ["perf", "enable"])
        assert result.exit_code != 0


# ─── CLI status negative ────────────────────────────────────────────────


class TestCliStatusNegative:
    def test_guest_error(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        mock_env.exec_powershell.side_effect = GuestAgentError("unreachable")
        result = runner.invoke(cli, ["perf", "status"])
        assert result.exit_code != 0


# ─── MCP enable negative ────────────────────────────────────────────────


class TestMcpEnableNegative:
    def test_guest_error(self, cfg):
        from winbox.mcp._perf import perf_enable
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("timeout")
        with patch("winbox.mcp._perf._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)):
            result = perf_enable()
        assert "error" in result
