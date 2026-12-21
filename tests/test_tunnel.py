"""Tests for the tunnel integration (KVM routing + ligolo-ng)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch, mock_open, call

import click
import pytest
from click.testing import CliRunner

from winbox.config import Config
from winbox.vm import VMState
from winbox.tunnel import (
    AGENT_VM_PATH,
    API_USER,
    API_PASS,
    TUN_INTERFACE,
    pidfile_path,
    tunnel_dir,
)


@pytest.fixture
def cfg(tmp_path):
    c = Config(winbox_dir=tmp_path / ".winbox")
    c.winbox_dir.mkdir(parents=True)
    c.iso_dir.mkdir(parents=True)
    c.shared_dir.mkdir(parents=True)
    return c


# ─── config ──────────────────────────────────────────────────────────────


class TestParseSubnets:
    def test_single_subnet(self):
        from winbox.cli.tunnel import _parse_subnets
        assert _parse_subnets("10.0.0.0/8", None) == ["10.0.0.0/8"]

    def test_from_file(self, tmp_path):
        from winbox.cli.tunnel import _parse_subnets
        f = tmp_path / "routes.txt"
        f.write_text("10.0.0.0/8\n172.16.0.0/12\n# comment\n\n192.168.100.0/24\n")
        result = _parse_subnets(None, str(f))
        assert result == ["10.0.0.0/8", "172.16.0.0/12", "192.168.100.0/24"]

    def test_subnet_plus_file(self, tmp_path):
        from winbox.cli.tunnel import _parse_subnets
        f = tmp_path / "routes.txt"
        f.write_text("172.16.0.0/12\n")
        result = _parse_subnets("10.0.0.0/8", str(f))
        assert result == ["10.0.0.0/8", "172.16.0.0/12"]

    def test_no_input(self):
        from winbox.cli.tunnel import _parse_subnets
        with pytest.raises(click.UsageError, match="specify"):
            _parse_subnets(None, None)

    def test_invalid_cidr(self):
        from winbox.cli.tunnel import _parse_subnets
        with pytest.raises(click.BadParameter, match="invalid CIDR"):
            _parse_subnets("not-a-cidr", None)

    def test_invalid_in_file(self, tmp_path):
        from winbox.cli.tunnel import _parse_subnets
        f = tmp_path / "bad.txt"
        f.write_text("10.0.0.0/8\ngarbage\n")
        with pytest.raises(click.BadParameter, match="invalid CIDR.*garbage"):
            _parse_subnets(None, str(f))

    def test_file_not_found(self):
        from winbox.cli.tunnel import _parse_subnets
        with pytest.raises(click.BadParameter, match="file not found"):
            _parse_subnets(None, "/nonexistent/routes.txt")

    def test_comments_and_blanks_skipped(self, tmp_path):
        from winbox.cli.tunnel import _parse_subnets
        f = tmp_path / "routes.txt"
        f.write_text("# header\n\n  # indented comment\n10.0.0.0/8\n  \n")
        result = _parse_subnets(None, str(f))
        assert result == ["10.0.0.0/8"]

    def test_strict_false_allows_host_bits(self):
        from winbox.cli.tunnel import _parse_subnets
        result = _parse_subnets("10.0.0.1/8", None)
        assert result == ["10.0.0.1/8"]

    def test_both_subnet_and_file(self, tmp_path):
        from winbox.cli.tunnel import _parse_subnets
        f = tmp_path / "extra.txt"
        f.write_text("172.16.0.0/12\n192.168.100.0/24\n")
        result = _parse_subnets("10.0.0.0/8", str(f))
        assert len(result) == 3
        assert result[0] == "10.0.0.0/8"
        assert "172.16.0.0/12" in result
        assert "192.168.100.0/24" in result


class TestRouteRmAll:
    def test_rm_no_args(self, mock_env):
        from winbox.cli import cli
        runner = CliRunner()
        result = runner.invoke(cli, ["tunnel", "route", "rm"])
        assert result.exit_code != 0
        assert "SUBNET or --all" in result.output

    def test_rm_all_kvm(self, cfg):
        from winbox.cli.tunnel import _parse_subnets
        # Tested via MCP since CLI needs full mock_env wiring
        from winbox.mcp._tunnel import tunnel_route
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.kvm.remove_host_route"), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = json.loads(tunnel_route(remove="10.0.0.0/8"))
        assert result["status"] == "ok"


class TestActiveModeState:
    def test_save_and_load(self, cfg):
        from winbox.tunnel import save_active_mode, load_active_mode
        assert load_active_mode(cfg) is None
        save_active_mode(cfg, "ligolo")
        assert load_active_mode(cfg) == "ligolo"
        save_active_mode(cfg, "kvm")
        assert load_active_mode(cfg) == "kvm"

    def test_clear(self, cfg):
        from winbox.tunnel import save_active_mode, load_active_mode, clear_active_mode
        save_active_mode(cfg, "ligolo")
        clear_active_mode(cfg)
        assert load_active_mode(cfg) is None

    def test_clear_when_absent(self, cfg):
        from winbox.tunnel import clear_active_mode
        clear_active_mode(cfg)


class TestConfigTunnelMode:
    def test_default_mode_is_kvm(self):
        cfg = Config()
        assert cfg.tunnel_mode == "kvm"

    def test_config_override_ligolo(self, tmp_path):
        cfg = Config(winbox_dir=tmp_path / ".winbox")
        cfg_file = cfg.config_file
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text("TUNNEL_MODE=ligolo\n")
        loaded = Config._apply_overrides(cfg, cfg_file)
        assert loaded.tunnel_mode == "ligolo"

    def test_config_invalid_mode_keeps_default(self, tmp_path):
        cfg = Config(winbox_dir=tmp_path / ".winbox")
        cfg_file = cfg.config_file
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text("TUNNEL_MODE=bogus\n")
        loaded = Config._apply_overrides(cfg, cfg_file)
        assert loaded.tunnel_mode == "kvm"


# ─── KVM routing module ─────────────────────────────────────────────────


class TestKvmEnableRouting:
    def test_enable_routing_success(self):
        from winbox.tunnel.kvm import enable_routing
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=0, stderr="")
        enable_routing(ga)
        ga.exec_powershell.assert_called_once()
        script = ga.exec_powershell.call_args[0][0]
        assert "IPEnableRouter" in script
        assert "RemoteAccess" in script

    def test_enable_routing_failure(self):
        from winbox.tunnel.kvm import enable_routing, KvmRoutingError
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=1, stderr="access denied")
        with pytest.raises(KvmRoutingError, match="enable routing failed"):
            enable_routing(ga)

    def test_enable_routing_guest_agent_error(self):
        from winbox.tunnel.kvm import enable_routing, KvmRoutingError
        from winbox.vm.guest import GuestAgentError
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("timeout")
        with pytest.raises(KvmRoutingError, match="enable routing"):
            enable_routing(ga)

    def test_disable_routing_success(self):
        from winbox.tunnel.kvm import disable_routing
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=0, stderr="")
        disable_routing(ga)
        script = ga.exec_powershell.call_args[0][0]
        assert "IPEnableRouter" in script
        assert "Value 0" in script

    def test_check_routing(self):
        from winbox.tunnel.kvm import check_routing
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(
            exitcode=0,
            stdout="IPEnableRouter=1\nRemoteAccess=Running\n",
        )
        info = check_routing(ga)
        assert info["ip_forward"] is True
        assert info["rras_status"] == "Running"

    def test_check_routing_disabled(self):
        from winbox.tunnel.kvm import check_routing
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(
            exitcode=0,
            stdout="IPEnableRouter=0\nRemoteAccess=Stopped\n",
        )
        info = check_routing(ga)
        assert info["ip_forward"] is False
        assert info["rras_status"] == "Stopped"

    def test_disable_routing_failure(self):
        from winbox.tunnel.kvm import disable_routing, KvmRoutingError
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=1, stderr="access denied")
        with pytest.raises(KvmRoutingError, match="disable routing failed"):
            disable_routing(ga)

    def test_disable_routing_guest_agent_error(self):
        from winbox.tunnel.kvm import disable_routing, KvmRoutingError
        from winbox.vm.guest import GuestAgentError
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("timeout")
        with pytest.raises(KvmRoutingError, match="disable routing"):
            disable_routing(ga)

    def test_check_routing_guest_agent_error(self):
        from winbox.tunnel.kvm import check_routing, KvmRoutingError
        from winbox.vm.guest import GuestAgentError
        ga = MagicMock()
        ga.exec_powershell.side_effect = GuestAgentError("vm unreachable")
        with pytest.raises(KvmRoutingError, match="check routing"):
            check_routing(ga)


class TestKvmHostRoutes:
    def test_add_host_route_success(self):
        from winbox.tunnel.kvm import add_host_route
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            add_host_route("10.0.0.0/8", "192.168.122.169")
        mock_run.assert_called_once_with(
            ["sudo", "ip", "route", "add", "10.0.0.0/8", "via", "192.168.122.169"],
            capture_output=True, text=True,
        )

    def test_add_host_route_already_exists(self):
        from winbox.tunnel.kvm import add_host_route
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=2, stderr="RTNETLINK answers: File exists")
            add_host_route("10.0.0.0/8", "192.168.122.169")

    def test_add_host_route_failure(self):
        from winbox.tunnel.kvm import add_host_route, KvmRoutingError
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=2, stderr="Network is unreachable")
            with pytest.raises(KvmRoutingError, match="Network is unreachable"):
                add_host_route("10.0.0.0/8", "192.168.122.169")

    def test_remove_host_route_success(self):
        from winbox.tunnel.kvm import remove_host_route
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            remove_host_route("10.0.0.0/8")
        mock_run.assert_called_once_with(
            ["sudo", "ip", "route", "del", "10.0.0.0/8"],
            capture_output=True, text=True,
        )

    def test_remove_host_route_already_gone(self):
        from winbox.tunnel.kvm import remove_host_route
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=2, stderr="RTNETLINK answers: No such process")
            remove_host_route("10.0.0.0/8")

    def test_remove_host_route_failure(self):
        from winbox.tunnel.kvm import remove_host_route, KvmRoutingError
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=2, stderr="Operation not permitted")
            with pytest.raises(KvmRoutingError, match="Operation not permitted"):
                remove_host_route("10.0.0.0/8")

    def test_list_host_routes(self):
        from winbox.tunnel.kvm import list_host_routes
        ip_route_output = (
            "default via 192.168.0.1 dev eth0\n"
            "10.0.0.0/8 via 192.168.122.169 dev virbr0\n"
            "172.16.0.0/12 via 192.168.122.169 dev virbr0\n"
            "192.168.0.0/24 dev eth0 proto kernel scope link src 192.168.0.83\n"
            "192.168.122.0/24 dev virbr0 proto kernel scope link src 192.168.122.1\n"
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=ip_route_output)
            routes = list_host_routes("192.168.122.169")
        assert routes == ["10.0.0.0/8", "172.16.0.0/12"]

    def test_list_host_routes_empty(self):
        from winbox.tunnel.kvm import list_host_routes
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="default via 192.168.0.1 dev eth0\n")
            routes = list_host_routes("192.168.122.169")
        assert routes == []

    def test_list_host_routes_failure(self):
        from winbox.tunnel.kvm import list_host_routes
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="")
            routes = list_host_routes("192.168.122.169")
        assert routes == []


# ─── MCP KVM tunnel_up ──────────────────────────────────────────────────


class TestMcpTunnelUpKvm:
    def test_kvm_up_happy(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=0, stderr="")
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, vm, ga)):
            result = json.loads(tunnel_up(mode="kvm"))
        assert result["status"] == "tunnel_up"
        assert result["mode"] == "kvm"
        assert result["vm_ip"] == "192.168.122.169"
        assert "subnets" not in result

    def test_kvm_up_no_vm_ip(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        vm = MagicMock()
        vm.ip.return_value = None
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, vm, MagicMock())):
            result = tunnel_up(mode="kvm")
        assert "error" in result
        assert "VM IP" in result

    def test_kvm_up_routing_error(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        from winbox.tunnel.kvm import KvmRoutingError
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        ga = MagicMock()
        ga.exec_powershell.side_effect = KvmRoutingError("access denied")
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, vm, ga)):
            result = tunnel_up(mode="kvm")
        assert "error" in result


# ─── MCP KVM tunnel_down ────────────────────────────────────────────────


class TestMcpTunnelDownKvm:
    def test_kvm_down_happy(self, cfg):
        from winbox.mcp._tunnel import tunnel_down
        from winbox.vm import VMState
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        vm.state.return_value = VMState.RUNNING
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(exitcode=0, stderr="")
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, ga)), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=["10.0.0.0/8"]), \
             patch("winbox.tunnel.kvm.remove_host_route"), \
             patch("winbox.tunnel.kvm.disable_routing"):
            result = json.loads(tunnel_down(mode="kvm"))
        assert result["status"] == "tunnel_down"
        assert result["mode"] == "kvm"

    def test_kvm_down_no_vm_ip(self, cfg):
        from winbox.mcp._tunnel import tunnel_down
        from winbox.vm import VMState
        vm = MagicMock()
        vm.ip.return_value = None
        vm.state.return_value = VMState.SHUTOFF
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())):
            result = json.loads(tunnel_down(mode="kvm"))
        assert result["status"] == "tunnel_down"
        assert any("not detected" in d for d in result["details"])


# ─── MCP KVM tunnel_routes ──────────────────────────────────────────────


class TestMcpTunnelRoutesKvm:
    def test_kvm_routes_happy(self, cfg):
        from winbox.mcp._tunnel import tunnel_routes
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=["10.0.0.0/8", "172.16.0.0/12"]), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = json.loads(tunnel_routes())
        assert result["mode"] == "kvm"
        assert len(result["routes"]) == 2
        assert result["routes"][0]["destination"] == "10.0.0.0/8"

    def test_kvm_routes_no_vm_ip(self, cfg):
        from winbox.mcp._tunnel import tunnel_routes
        vm = MagicMock()
        vm.ip.return_value = None
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = json.loads(tunnel_routes())
        assert result["routes"] == []
        assert "error" in result


# ─── MCP KVM tunnel_route ───────────────────────────────────────────────


class TestMcpTunnelRouteKvm:
    def test_kvm_route_add(self, cfg):
        from winbox.mcp._tunnel import tunnel_route
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.kvm.add_host_route"), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = json.loads(tunnel_route(add="10.0.0.0/8"))
        assert result["status"] == "ok"
        assert result["mode"] == "kvm"

    def test_kvm_route_remove(self, cfg):
        from winbox.mcp._tunnel import tunnel_route
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.kvm.remove_host_route"), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = json.loads(tunnel_route(remove="10.0.0.0/8"))
        assert result["status"] == "ok"

    def test_kvm_route_no_vm_ip(self, cfg):
        from winbox.mcp._tunnel import tunnel_route
        vm = MagicMock()
        vm.ip.return_value = None
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.load_active_mode", return_value="kvm"):
            result = tunnel_route(add="10.0.0.0/8")
        assert "error" in result
        assert "VM IP" in result


# ─── CLI tunnel status ────────────────────────────────────────────────────


class TestCliTunnelStatus:
    """CLI ``winbox tunnel status`` output tests."""

    def test_no_proxy_no_duplicate_output(self, mock_env):
        """When proxy not running, only 'not running' prints — no PID None line."""
        from winbox.cli import cli

        mock_env._vm.ip.return_value = None
        runner = CliRunner()
        with patch("winbox.tunnel.proxy.is_running", return_value=None), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=[]):
            result = runner.invoke(cli, ["tunnel", "status"])
        assert result.exit_code == 0
        assert "Ligolo proxy not running" in result.output
        assert "Proxy running" not in result.output
        assert "PID None" not in result.output
        assert "API error" not in result.output

    def test_proxy_running_shows_pid(self, mock_env):
        from winbox.cli import cli
        from winbox.tunnel.api import ApiError

        mock_env._vm.ip.return_value = None
        runner = CliRunner()
        mock_agents = [{"Name": "agent1", "SessionID": "s1", "Running": True}]
        with patch("winbox.tunnel.proxy.is_running", return_value=9999), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.list_interfaces", return_value={}), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=[]):
            result = runner.invoke(cli, ["tunnel", "status"])
        assert result.exit_code == 0
        assert "Ligolo proxy running (PID 9999)" in result.output
        assert "Agent: agent1" in result.output

    def test_proxy_running_api_error(self, mock_env):
        """When proxy running but API unreachable, error shows once."""
        from winbox.cli import cli
        from winbox.tunnel.api import ApiError

        mock_env._vm.ip.return_value = None
        runner = CliRunner()
        with patch("winbox.tunnel.proxy.is_running", return_value=1234), \
             patch("winbox.tunnel.api.auth", side_effect=ApiError("POST /api/auth -> refused")), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=[]):
            result = runner.invoke(cli, ["tunnel", "status"])
        assert result.exit_code == 0
        assert "Ligolo proxy running (PID 1234)" in result.output
        assert result.output.count("API error") == 1

    def test_kvm_routes_shown(self, mock_env):
        from winbox.cli import cli

        mock_env._vm.ip.return_value = "192.168.122.169"
        mock_env._vm.state.return_value = VMState.RUNNING
        runner = CliRunner()
        with patch("winbox.tunnel.kvm.list_host_routes", return_value=["10.0.0.0/8"]), \
             patch("winbox.tunnel.kvm.check_routing", return_value={"ip_forward": True, "rras_status": "Running"}), \
             patch("winbox.tunnel.proxy.is_running", return_value=None):
            result = runner.invoke(cli, ["tunnel", "status"])
        assert result.exit_code == 0
        assert "KVM routes via 192.168.122.169" in result.output
        assert "10.0.0.0/8" in result.output
        assert "IP forwarding" in result.output


# ─── MCP tunnel_status (updated for dual-mode) ──────────────────────────


class TestMcpTunnelStatus:
    def test_status_no_tunnel(self, cfg):
        from winbox.mcp._tunnel import tunnel_status
        from winbox.vm import VMState
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        vm.state.return_value = VMState.RUNNING
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(
            exitcode=0, stdout="IPEnableRouter=0\nRemoteAccess=Stopped\n",
        )
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, ga)), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=[]), \
             patch("winbox.tunnel.proxy.is_running", return_value=None):
            result = json.loads(tunnel_status())
        assert result["default_mode"] == "kvm"
        assert result["kvm"]["ip_forward"] is False
        assert result["kvm"]["routes"] == []
        assert result["ligolo"]["proxy_running"] is False

    def test_status_kvm_active(self, cfg):
        from winbox.mcp._tunnel import tunnel_status
        from winbox.vm import VMState
        vm = MagicMock()
        vm.ip.return_value = "192.168.122.169"
        vm.state.return_value = VMState.RUNNING
        ga = MagicMock()
        ga.exec_powershell.return_value = MagicMock(
            exitcode=0, stdout="IPEnableRouter=1\nRemoteAccess=Running\n",
        )
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, ga)), \
             patch("winbox.tunnel.kvm.list_host_routes", return_value=["10.0.0.0/8"]), \
             patch("winbox.tunnel.proxy.is_running", return_value=None):
            result = json.loads(tunnel_status())
        assert result["kvm"]["ip_forward"] is True
        assert result["kvm"]["routes"] == ["10.0.0.0/8"]

    def test_status_ligolo_active(self, cfg):
        from winbox.mcp._tunnel import tunnel_status
        from winbox.vm import VMState
        vm = MagicMock()
        vm.ip.return_value = None
        vm.state.return_value = VMState.SHUTOFF
        mock_agents = [{"Name": "test", "SessionID": "abc", "Running": True, "id": 1}]
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, vm, MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.list_interfaces", return_value={}):
            result = json.loads(tunnel_status())
        assert result["ligolo"]["proxy_running"] is True
        assert result["ligolo"]["tunnel_active"] is True


# ─── MCP ligolo tunnel_down (backward compat) ───────────────────────────


class TestMcpTunnelDownLigolo:
    def test_down_idempotent(self, cfg):
        from winbox.mcp._tunnel import tunnel_down
        ga = MagicMock()
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.is_running", return_value=None), \
             patch("winbox.tunnel.proxy.stop", return_value=False):
            result = json.loads(tunnel_down(mode="ligolo"))
            assert result["status"] == "tunnel_down"
            assert result["mode"] == "ligolo"


# ─── proxy lifecycle ──────────────────────────────────────────────────────


class TestProxyLifecycle:
    def test_find_proxy_on_path(self, cfg):
        from winbox.tunnel import proxy
        with patch("shutil.which", return_value="/usr/bin/ligolo-proxy"):
            assert proxy.find_proxy() == "/usr/bin/ligolo-proxy"

    def test_find_proxy_missing(self, cfg):
        from winbox.tunnel import proxy
        with patch("shutil.which", return_value=None):
            with pytest.raises(proxy.ProxyNotFound):
                proxy.find_proxy()

    def test_read_pidfile_missing(self, cfg):
        from winbox.tunnel import proxy
        assert proxy.read_pidfile(cfg) is None

    def test_read_pidfile_valid(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        assert proxy.read_pidfile(cfg) == 12345

    def test_read_pidfile_garbage(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("not-a-pid\n")
        assert proxy.read_pidfile(cfg) is None

    def test_is_running_no_pidfile(self, cfg):
        from winbox.tunnel import proxy
        assert proxy.is_running(cfg) is None

    def test_is_running_stale_pid(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("99999\n")
        with patch.object(proxy, "_pid_alive", return_value=False):
            assert proxy.is_running(cfg) is None
        assert not pf.exists()

    def test_is_running_live_proxy(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        with patch.object(proxy, "_pid_alive", return_value=True), \
             patch.object(proxy, "_is_proxy_proc", return_value=True):
            assert proxy.is_running(cfg) == 12345

    def test_is_running_recycled_pid(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        with patch.object(proxy, "_pid_alive", return_value=True), \
             patch.object(proxy, "_is_proxy_proc", return_value=False):
            assert proxy.is_running(cfg) is None
        assert not pf.exists()

    def test_stop_no_pidfile(self, cfg):
        from winbox.tunnel import proxy
        assert proxy.stop(cfg) is False

    def test_stop_stale_pid(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("99999\n")
        with patch.object(proxy, "_pid_alive", return_value=False):
            assert proxy.stop(cfg) is False
        assert not pf.exists()

    def test_stop_live_proxy(self, cfg):
        from winbox.tunnel import proxy
        pf = pidfile_path(cfg)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text("12345\n")
        killed = []
        with patch.object(proxy, "_pid_alive", side_effect=[True, True, False]), \
             patch.object(proxy, "_is_proxy_proc", return_value=True), \
             patch("os.kill", side_effect=lambda pid, sig: killed.append((pid, sig))):
            assert proxy.stop(cfg) is True
        assert (12345, 15) in killed  # SIGTERM
        assert not pf.exists()


# ─── API client ───────────────────────────────────────────────────────────


class TestApiClient:
    def test_ping_success(self, cfg):
        from winbox.tunnel import api
        resp = b'{"token": "jwt123"}'
        with patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: MagicMock(read=lambda: resp)
            m.return_value.__exit__ = MagicMock(return_value=False)
            assert api.ping(cfg) is True

    def test_ping_failure(self, cfg):
        from winbox.tunnel import api
        import urllib.error
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("refused")):
            assert api.ping(cfg) is False

    def test_auth_returns_token(self, cfg):
        from winbox.tunnel import api
        resp = b'{"token": "jwt-test-token"}'
        with patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: MagicMock(read=lambda: resp)
            m.return_value.__exit__ = MagicMock(return_value=False)
            assert api.auth(cfg) == "jwt-test-token"


# ─── MCP ligolo tunnel_routes ───────────────────────────────────────────


class TestMcpTunnelRoutesLigolo:
    def test_routes_proxy_not_running(self, cfg):
        from winbox.mcp._tunnel import tunnel_routes
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=None), \
             patch("winbox.tunnel.load_active_mode", return_value="ligolo"):
            result = tunnel_routes()
            assert "error" in result
            assert "proxy not running" in result

    def test_routes_interface_not_found(self, cfg):
        from winbox.mcp._tunnel import tunnel_routes
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.list_interfaces", return_value={}), \
             patch("winbox.tunnel.load_active_mode", return_value="ligolo"):
            result = json.loads(tunnel_routes())
            assert result["routes"] == []
            assert "not found" in result.get("error", "")

    def test_routes_lists_active(self, cfg):
        from winbox.mcp._tunnel import tunnel_routes
        mock_interfaces = {
            "ligolo": {
                "Routes": [
                    {"Destination": "10.0.0.0/8", "Active": True},
                    {"Destination": "172.16.0.0/12", "Active": True},
                ],
                "Active": True,
            }
        }
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.list_interfaces", return_value=mock_interfaces), \
             patch("winbox.tunnel.load_active_mode", return_value="ligolo"):
            result = json.loads(tunnel_routes())
            assert len(result["routes"]) == 2
            assert result["routes"][0]["Destination"] == "10.0.0.0/8"


# ─── API first_agent_id ──────────────────────────────────────────────────


class TestApiFirstAgentId:
    def test_no_agents(self, cfg):
        from winbox.tunnel import api
        with patch("winbox.tunnel.api.agents", return_value=[]):
            assert api.first_agent_id(cfg, "tok") is None

    def test_found(self, cfg):
        from winbox.tunnel import api
        with patch("winbox.tunnel.api.agents", return_value=[{"id": 5, "Name": "test"}]):
            assert api.first_agent_id(cfg, "tok") == 5

    def test_uppercase_id(self, cfg):
        from winbox.tunnel import api
        with patch("winbox.tunnel.api.agents", return_value=[{"ID": 3, "Name": "test"}]):
            assert api.first_agent_id(cfg, "tok") == 3


# ─── MCP tunnel_listeners ───────────────────────────────────────────────


class TestMcpTunnelListeners:
    def test_listeners_proxy_not_running(self, cfg):
        from winbox.mcp._tunnel import tunnel_listeners
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=None):
            result = tunnel_listeners()
            assert "error" in result
            assert "proxy not running" in result

    def test_listeners_empty(self, cfg):
        from winbox.mcp._tunnel import tunnel_listeners
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.list_listeners", return_value=[]):
            result = json.loads(tunnel_listeners())
            assert result["listeners"] == []

    def test_listeners_returns_data(self, cfg):
        from winbox.mcp._tunnel import tunnel_listeners
        mock_data = [
            {"ListenerID": 0, "AgentID": 1, "ListenerAddr": "0.0.0.0:445",
             "RedirectAddr": "127.0.0.1:445", "Online": True, "Network": "tcp"}
        ]
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.list_listeners", return_value=mock_data):
            result = json.loads(tunnel_listeners())
            assert len(result["listeners"]) == 1
            assert result["listeners"][0]["ListenerAddr"] == "0.0.0.0:445"


# ─── MCP tunnel_listener (add/remove) ───────────────────────────────────


class TestMcpTunnelListener:
    def test_listener_no_params(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        result = tunnel_listener()
        assert "error" in result

    def test_listener_add_missing_redirect(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        result = tunnel_listener(add_addr="0.0.0.0:445")
        assert "error" in result
        assert "add_redirect" in result

    def test_listener_proxy_not_running(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=None):
            result = tunnel_listener(add_addr="0.0.0.0:445", add_redirect="127.0.0.1:445")
            assert "proxy not running" in result

    def test_listener_no_agent(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.first_agent_id", return_value=None):
            result = tunnel_listener(add_addr="0.0.0.0:445", add_redirect="127.0.0.1:445")
            assert "no agent" in result

    def test_listener_add_happy(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="")
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.first_agent_id", return_value=1), \
             patch("winbox.tunnel.api.create_listener"):
            result = json.loads(tunnel_listener(add_addr="0.0.0.0:445", add_redirect="127.0.0.1:445"))
            assert result["status"] == "ok"
            assert any("created" in r for r in result["results"])

    def test_listener_add_port_in_use(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        ga = MagicMock()
        ga.exec.return_value = MagicMock(
            stdout="  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n"
        )
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.first_agent_id", return_value=1):
            result = tunnel_listener(add_addr="0.0.0.0:445", add_redirect="127.0.0.1:445")
            assert "already in use" in result

    def test_listener_remove_happy(self, cfg):
        from winbox.mcp._tunnel import tunnel_listener
        with patch("winbox.mcp._tunnel._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch("winbox.tunnel.proxy.is_running", return_value=12345), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.first_agent_id", return_value=1), \
             patch("winbox.tunnel.api.delete_listener"):
            result = json.loads(tunnel_listener(remove_id=0))
            assert result["status"] == "ok"
            assert any("removed" in r for r in result["results"])


# ─── interface create tolerance (ligolo) ────────────────────────────────


class TestInterfaceCreateTolerance:
    """tunnel_up ligolo must tolerate 'already exists' and 'device busy'."""

    def test_tunnel_up_tolerates_busy_interface(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        from winbox.tunnel.api import ApiError
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="OK")
        ga.exec_argv_detached.return_value = 1
        mock_agents = [{"id": 1, "Name": "test", "Running": True}]
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.find_proxy", return_value="/usr/bin/ligolo-proxy"), \
             patch("winbox.tunnel.proxy.start", return_value=99), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.create_interface", side_effect=ApiError(
                 "POST /api/v1/interfaces -> 500: {'error': 'Tuntap IOCTL TUNSETIFF failed [0], errno device or resource busy'}"
             )), \
             patch("winbox.tunnel.api.start_tunnel"):
            result = json.loads(tunnel_up(mode="ligolo"))
            assert result["status"] == "tunnel_up"

    def test_tunnel_up_tolerates_already_exists(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        from winbox.tunnel.api import ApiError
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="OK")
        ga.exec_argv_detached.return_value = 1
        mock_agents = [{"id": 1, "Name": "test", "Running": True}]
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.find_proxy", return_value="/usr/bin/ligolo-proxy"), \
             patch("winbox.tunnel.proxy.start", return_value=99), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.create_interface", side_effect=ApiError(
                 "POST /api/v1/interfaces -> 500: {'error': 'interface already exists'}"
             )), \
             patch("winbox.tunnel.api.start_tunnel"):
            result = json.loads(tunnel_up(mode="ligolo"))
            assert result["status"] == "tunnel_up"

    def test_tunnel_up_fails_on_other_interface_error(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        from winbox.tunnel.api import ApiError
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="OK")
        ga.exec_argv_detached.return_value = 1
        mock_agents = [{"id": 1, "Name": "test", "Running": True}]
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.find_proxy", return_value="/usr/bin/ligolo-proxy"), \
             patch("winbox.tunnel.proxy.start", return_value=99), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.create_interface", side_effect=ApiError(
                 "POST /api/v1/interfaces -> 500: {'error': 'permission denied'}"
             )):
            result = tunnel_up(mode="ligolo")
            assert "error: create interface" in result


# ─── agent launch uses exec_argv_detached ────────────────────────────────


class TestAgentLaunch:
    """tunnel_up ligolo must launch agent via exec_argv_detached."""

    def test_tunnel_up_uses_exec_argv_detached(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        ga = MagicMock()
        ga.exec.return_value = MagicMock(stdout="OK")
        ga.exec_argv_detached.return_value = 1
        mock_agents = [{"id": 1, "Name": "test", "Running": True}]
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.find_proxy", return_value="/usr/bin/ligolo-proxy"), \
             patch("winbox.tunnel.proxy.start", return_value=99), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.create_interface"), \
             patch("winbox.tunnel.api.start_tunnel"):
            tunnel_up(mode="ligolo")
        ga.exec_argv_detached.assert_called_once()
        call_args = ga.exec_argv_detached.call_args
        assert call_args[0][0] == r"C:\Tools\ligolo-agent.exe"
        assert "-connect" in call_args[0][1]
        assert "-ignore-cert" in call_args[0][1]
        assert "-retry" in call_args[0][1]


# ─── copy command quoting ────────────────────────────────────────────────


class TestCopyCommand:
    """Agent upload copy command must not use quoted paths."""

    def test_copy_command_unquoted(self, cfg):
        from winbox.mcp._tunnel import tunnel_up
        ga = MagicMock()
        ga.exec.side_effect = [
            MagicMock(stdout="MISSING"),  # existence check
            MagicMock(stdout="1 file(s) copied."),  # copy
            MagicMock(stdout=""),  # taskkill
        ]
        ga.exec_argv_detached.return_value = 1
        mock_agents = [{"id": 1, "Name": "test", "Running": True}]
        (cfg.iso_dir / "ligolo-agent.exe").write_bytes(b"fake")
        with patch("winbox.mcp._tunnel._ensure_vm_ready", return_value=(cfg, MagicMock(), ga)), \
             patch("winbox.tunnel.proxy.find_proxy", return_value="/usr/bin/ligolo-proxy"), \
             patch("winbox.tunnel.proxy.start", return_value=99), \
             patch("winbox.tunnel.api.auth", return_value="tok"), \
             patch("winbox.tunnel.api.agents", return_value=mock_agents), \
             patch("winbox.tunnel.api.create_interface"), \
             patch("winbox.tunnel.api.start_tunnel"):
            tunnel_up(mode="ligolo")
        copy_call = ga.exec.call_args_list[1]
        copy_cmd = copy_call[0][0]
        assert '"Z:\\' not in copy_cmd, f"copy should not quote Z:\\ path: {copy_cmd}"
        assert '"C:\\' not in copy_cmd, f"copy should not quote C:\\ path: {copy_cmd}"
        assert "Z:\\ligolo-agent.exe" in copy_cmd
        assert "C:\\Tools\\ligolo-agent.exe" in copy_cmd


# ─── exec_argv_detached method ──────────────────────────────────────────


class TestExecArgvDetached:
    """GuestAgent.exec_argv_detached launches binary without cmd.exe wrapper."""

    def test_payload_no_cmd_wrapper(self):
        from winbox.vm.guest import GuestAgent
        from unittest.mock import PropertyMock
        ga = GuestAgent.__new__(GuestAgent)
        payloads = []
        ga._start_guest_exec = lambda p: payloads.append(p) or 42
        result = ga.exec_argv_detached(
            r"C:\Tools\ligolo-agent.exe",
            ["-connect", "192.168.122.1:11601", "-ignore-cert"],
        )
        assert result == 42
        assert len(payloads) == 1
        p = payloads[0]["arguments"]
        assert p["path"] == r"C:\Tools\ligolo-agent.exe"
        assert p["arg"] == ["-connect", "192.168.122.1:11601", "-ignore-cert"]
        assert p["capture-output"] is False


# ─── downloads ────────────────────────────────────────────────────────────


class TestDownloads:
    def test_ligolo_constants_defined(self):
        from winbox.setup.installer.downloads import (
            LIGOLO_AGENT_EXE,
            LIGOLO_AGENT_SHA256,
            LIGOLO_AGENT_URL,
            LIGOLO_AGENT_ZIP,
        )
        assert LIGOLO_AGENT_EXE == "ligolo-agent.exe"
        assert len(LIGOLO_AGENT_SHA256) == 64
        assert "ligolo-ng" in LIGOLO_AGENT_URL
        assert LIGOLO_AGENT_ZIP == "ligolo-agent.zip"

    def test_ligolo_cached(self, cfg):
        from winbox.setup.installer.downloads import (
            LIGOLO_AGENT_EXE,
            LIGOLO_AGENT_SHA256,
            download_ligolo_agent,
        )
        dest = cfg.iso_dir / LIGOLO_AGENT_EXE
        dest.write_bytes(b"fake")
        with patch("winbox.setup.installer.downloads._sha256", return_value=LIGOLO_AGENT_SHA256):
            result = download_ligolo_agent(cfg)
            assert result == dest


# ─── provision ────────────────────────────────────────────────────────────


class TestProvision:
    def test_ligolo_included_in_provision_imports(self):
        from winbox.setup.installer.provision import LIGOLO_AGENT_EXE
        assert LIGOLO_AGENT_EXE == "ligolo-agent.exe"
