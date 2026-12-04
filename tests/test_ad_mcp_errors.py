"""MCP unit tests — AD group delete, GuestAgent error handling, boundary validation."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from winbox.config import Config
from winbox.vm import VMState
from winbox.vm.guest import ExecResult
from winbox.vm.guest_types import (
    GuestAgentError,
    GuestAgentUnreachable,
    GuestExecAbandoned,
)


@pytest.fixture
def cfg(tmp_path):
    c = Config(winbox_dir=tmp_path / ".winbox")
    c.winbox_dir.mkdir(parents=True)
    c.shared_dir.mkdir(parents=True)
    c.tools_dir.mkdir(parents=True)
    c.loot_dir.mkdir(parents=True)
    return c


@pytest.fixture
def mock_mcp(cfg):
    """Patch MCP internals for AD tool unit tests."""
    import winbox.mcp._common as _common

    ga = MagicMock()
    ga.ping.return_value = True

    vm = MagicMock()
    vm.state.return_value = VMState.RUNNING

    _common._cfg = cfg
    _common._vm = vm
    _common._ga = ga
    _common._initialized = True

    yield ga, vm, cfg

    _common._cfg = None
    _common._vm = None
    _common._ga = None
    _common._initialized = False


# ─── ad_group_delete ─────────────────────────────────────────────────────────


class TestMCPGroupDelete:
    def test_delete_success(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.return_value = ExecResult(0, "", "")
        from winbox.mcp._ad_objects import ad_group_delete

        result = json.loads(ad_group_delete(name="OldGroup"))
        assert result["deleted"] is True
        assert result["name"] == "OldGroup"

    def test_delete_ps_failure(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.return_value = ExecResult(
            1, "", "Cannot find an object",
        )
        from winbox.mcp._ad_objects import ad_group_delete

        result = ad_group_delete(name="NoSuchGroup")
        assert "exit code" in result.lower() or "cannot find" in result.lower()


# ─── GuestAgent error propagation through AD MCP tools ──────────────────────


class TestMCPGuestAgentErrors:
    def test_user_create_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("ADWS timeout")
        from winbox.mcp._ad_objects import ad_user_create

        with pytest.raises(RuntimeError, match="ADWS timeout"):
            ad_user_create(sam="testuser", password="P@ss1")

    def test_group_create_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("connection reset")
        from winbox.mcp._ad_objects import ad_group_create

        with pytest.raises(RuntimeError, match="connection reset"):
            ad_group_create(name="TestGroup")

    def test_gpo_create_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("agent gone")
        from winbox.mcp._ad_gpo import ad_gpo_create

        with pytest.raises(RuntimeError, match="agent gone"):
            ad_gpo_create(name="TestGPO")

    def test_dfs_create_guest_error_on_install(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("feature install failed")
        from winbox.mcp._ad_dfs import ad_dfs_create

        with pytest.raises(RuntimeError, match="feature install"):
            ad_dfs_create(namespace="test-ns", target=r"\\S\X")

    def test_user_create_abandoned(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestExecAbandoned(
            "lost contact", pid=42,
        )
        from winbox.mcp._ad_objects import ad_user_create

        with pytest.raises(RuntimeError, match="unreachable|reboot"):
            ad_user_create(sam="testuser", password="P@ss1")

    def test_gpo_create_unreachable(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentUnreachable(
            "agent not responding",
        )
        from winbox.mcp._ad_gpo import ad_gpo_create

        with pytest.raises(RuntimeError, match="unreachable|reboot"):
            ad_gpo_create(name="TestGPO")

    def test_dfs_create_error_on_namespace_step(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = [
            ExecResult(0, "installed", ""),
            ExecResult(0, "SYSVOL\nready", ""),
            GuestExecAbandoned("lost contact on namespace create", pid=7),
        ]
        from winbox.mcp._ad_dfs import ad_dfs_create

        with pytest.raises(RuntimeError, match="lost contact"):
            ad_dfs_create(namespace="test-ns", target=r"\\S\X")

    def test_ou_create_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("transport closed")
        from winbox.mcp._ad_objects import ad_ou_create

        with pytest.raises(RuntimeError, match="transport closed"):
            ad_ou_create(name="TestOU")


# ─── user ops + gpupdate guest errors ────────────────────────────────────────


class TestMCPUserOpsGuestErrors:
    def test_enable_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("ADWS timeout")
        from winbox.mcp._ad_user_ops import ad_user_enable

        with pytest.raises(RuntimeError, match="ADWS timeout"):
            ad_user_enable(sam="jdoe")

    def test_disable_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("connection reset")
        from winbox.mcp._ad_user_ops import ad_user_disable

        with pytest.raises(RuntimeError, match="connection reset"):
            ad_user_disable(sam="jdoe")

    def test_reset_password_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentError("agent gone")
        from winbox.mcp._ad_user_ops import ad_user_reset_password

        with pytest.raises(RuntimeError, match="agent gone"):
            ad_user_reset_password(sam="jdoe", password="x")

    def test_unlock_unreachable(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.side_effect = GuestAgentUnreachable("not responding")
        from winbox.mcp._ad_user_ops import ad_user_unlock

        with pytest.raises(RuntimeError, match="unreachable|reboot"):
            ad_user_unlock(sam="jdoe")

    def test_gpupdate_guest_error(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec.side_effect = GuestAgentError("agent gone")
        from winbox.mcp._ad_gpo import ad_gpo_gpupdate

        with pytest.raises(RuntimeError, match="agent gone"):
            ad_gpo_gpupdate()


# ─── MCP boundary validation ────────────────────────────────────────────────


class TestMCPBoundaryValidation:
    def test_user_create_20_char_sam(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.return_value = ExecResult(0, "", "")
        from winbox.mcp._ad_objects import ad_user_create

        result = json.loads(ad_user_create(sam="a" * 20, password="P@ss1"))
        assert result["created"] is True

    def test_user_create_21_char_sam(self, mock_mcp):
        from winbox.mcp._ad_objects import ad_user_create

        with pytest.raises(ValueError):
            ad_user_create(sam="a" * 21, password="P@ss1")

    def test_gpo_create_128_char_name(self, mock_mcp):
        ga, vm, cfg = mock_mcp
        ga.exec_powershell.return_value = ExecResult(0, "", "")
        from winbox.mcp._ad_gpo import ad_gpo_create

        result = json.loads(ad_gpo_create(name="a" * 128))
        assert result["created"] is True

    def test_gpo_create_129_char_name(self, mock_mcp):
        from winbox.mcp._ad_gpo import ad_gpo_create

        with pytest.raises(ValueError):
            ad_gpo_create(name="a" * 129)

    def test_dfs_create_81_char_namespace(self, mock_mcp):
        from winbox.mcp._ad_dfs import ad_dfs_create

        with pytest.raises(ValueError):
            ad_dfs_create(namespace="n" * 81, target=r"\\S\X")
