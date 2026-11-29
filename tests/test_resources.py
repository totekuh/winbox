"""Tests for VM resource management (CPU/RAM)."""

from __future__ import annotations

import json
import subprocess
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock, patch, call

import pytest
from click.testing import CliRunner

from winbox.config import Config
from winbox.vm.resources import get_resources, set_resources, ResourceError


SAMPLE_XML = """\
<domain type='kvm'>
  <name>winbox</name>
  <memory unit='KiB'>4194304</memory>
  <currentMemory unit='KiB'>4194304</currentMemory>
  <memoryBacking>
    <source type='memfd'/>
    <access mode='shared'/>
  </memoryBacking>
  <vcpu placement='static'>4</vcpu>
  <cpu mode='host-passthrough' check='none' migratable='on'>
    <topology sockets='1' dies='1' clusters='1' cores='4' threads='1'/>
  </cpu>
</domain>
"""

SAMPLE_XML_NO_TOPOLOGY = """\
<domain type='kvm'>
  <name>winbox</name>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>8388608</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <cpu mode='host-passthrough' check='none' migratable='on'/>
</domain>
"""

SAMPLE_XML_NO_CPU = """\
<domain type='kvm'>
  <name>winbox</name>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>2097152</currentMemory>
  <vcpu placement='static'>1</vcpu>
</domain>
"""


def _proc(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


@pytest.fixture
def cfg(tmp_path):
    c = Config(winbox_dir=tmp_path / ".winbox")
    c.winbox_dir.mkdir(parents=True)
    c.config_source = c.config_file
    c.config_file.parent.mkdir(parents=True, exist_ok=True)
    c.config_file.write_text("")
    return c


_VIRSH = "winbox.vm.resources.virsh_run"
_VM = "winbox.vm.lifecycle.VM"
_GET_RES = "winbox.vm.resources.get_resources"
_SET_RES = "winbox.vm.resources.set_resources"


# ─── get_resources ───────────────────────────────────────────────────────


class TestGetResources:
    def test_basic(self, cfg):
        with patch(_VIRSH, return_value=_proc(stdout=SAMPLE_XML)):
            info = get_resources(cfg)
        assert info["ram_mb"] == 4096
        assert info["cpus"] == 4
        assert info["sockets"] == 1
        assert info["cores"] == 4
        assert info["threads"] == 1

    def test_no_topology(self, cfg):
        with patch(_VIRSH, return_value=_proc(stdout=SAMPLE_XML_NO_TOPOLOGY)):
            info = get_resources(cfg)
        assert info["cpus"] == 2
        assert info["ram_mb"] == 8192
        assert info["sockets"] == 1
        assert info["cores"] == 2
        assert info["threads"] == 1

    def test_no_cpu_element(self, cfg):
        with patch(_VIRSH, return_value=_proc(stdout=SAMPLE_XML_NO_CPU)):
            info = get_resources(cfg)
        assert info["cpus"] == 1
        assert info["ram_mb"] == 2048

    def test_virsh_failure(self, cfg):
        with patch(_VIRSH, return_value=_proc(returncode=1, stderr="not found")):
            with pytest.raises(ResourceError, match="cannot read domain XML"):
                get_resources(cfg)

    def test_invalid_xml(self, cfg):
        with patch(_VIRSH, return_value=_proc(stdout="<broken")):
            with pytest.raises(ResourceError, match="domain XML is invalid"):
                get_resources(cfg)


# ─── set_resources ───────────────────────────────────────────────────────


class TestSetResources:
    def test_set_both(self, cfg):
        from winbox.vm import VMState
        defined_xmls = []
        call_count = [0]

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                call_count[0] += 1
                if call_count[0] == 1:
                    return _proc(stdout=SAMPLE_XML)
                xml = defined_xmls[-1] if defined_xmls else SAMPLE_XML
                return _proc(stdout=xml)
            if args[0] == "define":
                defined_xmls.append(open(args[1]).read())
                return _proc()
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            info = set_resources(cfg, cpus=8, ram_mb=16384)

        assert info["cpus"] == 8
        assert info["ram_mb"] == 16384
        assert len(defined_xmls) == 1
        root = ET.fromstring(defined_xmls[0])
        assert root.find("vcpu").text == "8"
        assert root.find("memory").text == str(16384 * 1024)
        topo = root.find("cpu/topology")
        assert topo.get("sockets") == "1"
        assert topo.get("cores") == "8"
        assert cfg.config_file.read_text().count("VM_RAM=16384") == 1
        assert cfg.config_file.read_text().count("VM_CPUS=8") == 1

    def test_set_cpus_only(self, cfg):
        from winbox.vm import VMState
        defined_xmls = []
        call_count = [0]

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                call_count[0] += 1
                if call_count[0] == 1:
                    return _proc(stdout=SAMPLE_XML)
                return _proc(stdout=defined_xmls[-1] if defined_xmls else SAMPLE_XML)
            if args[0] == "define":
                defined_xmls.append(open(args[1]).read())
                return _proc()
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            info = set_resources(cfg, cpus=2)

        assert info["cpus"] == 2
        root = ET.fromstring(defined_xmls[0])
        assert root.find("memory").text == "4194304"
        assert "VM_RAM" not in cfg.config_file.read_text()
        assert "VM_CPUS=2" in cfg.config_file.read_text()

    def test_set_ram_only(self, cfg):
        from winbox.vm import VMState
        defined_xmls = []
        call_count = [0]

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                call_count[0] += 1
                if call_count[0] == 1:
                    return _proc(stdout=SAMPLE_XML)
                return _proc(stdout=defined_xmls[-1] if defined_xmls else SAMPLE_XML)
            if args[0] == "define":
                defined_xmls.append(open(args[1]).read())
                return _proc()
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            info = set_resources(cfg, ram_mb=8192)

        assert info["ram_mb"] == 8192
        root = ET.fromstring(defined_xmls[0])
        assert root.find("vcpu").text == "4"
        assert "VM_RAM=8192" in cfg.config_file.read_text()
        assert "VM_CPUS" not in cfg.config_file.read_text()

    def test_creates_topology_when_missing(self, cfg):
        from winbox.vm import VMState
        defined_xmls = []

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                return _proc(stdout=SAMPLE_XML_NO_TOPOLOGY)
            if args[0] == "define":
                defined_xmls.append(open(args[1]).read())
                return _proc()
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            set_resources(cfg, cpus=4)

        root = ET.fromstring(defined_xmls[0])
        topo = root.find("cpu/topology")
        assert topo is not None
        assert topo.get("sockets") == "1"
        assert topo.get("cores") == "4"

    def test_creates_cpu_element_when_missing(self, cfg):
        from winbox.vm import VMState
        defined_xmls = []

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                return _proc(stdout=SAMPLE_XML_NO_CPU)
            if args[0] == "define":
                defined_xmls.append(open(args[1]).read())
                return _proc()
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            set_resources(cfg, cpus=6)

        root = ET.fromstring(defined_xmls[0])
        cpu = root.find("cpu")
        assert cpu is not None
        assert cpu.get("mode") == "host-passthrough"
        topo = cpu.find("topology")
        assert topo.get("cores") == "6"


# ─── set_resources negative ─────────────────────────────────────────────


class TestSetResourcesNegative:
    def test_vm_running(self, cfg):
        from winbox.vm import VMState
        with patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.RUNNING
            with pytest.raises(ResourceError, match="must be shut off"):
                set_resources(cfg, cpus=4)

    def test_nothing_specified(self, cfg):
        from winbox.vm import VMState
        with patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            with pytest.raises(ResourceError, match="specify cpus or ram_mb"):
                set_resources(cfg)

    def test_invalid_cpus(self, cfg):
        from winbox.vm import VMState
        with patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            with pytest.raises(ResourceError, match="cpus must be > 0"):
                set_resources(cfg, cpus=0)

    def test_negative_cpus(self, cfg):
        from winbox.vm import VMState
        with patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            with pytest.raises(ResourceError, match="cpus must be > 0"):
                set_resources(cfg, cpus=-1)

    def test_invalid_ram(self, cfg):
        from winbox.vm import VMState
        with patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            with pytest.raises(ResourceError, match="ram_mb must be > 0"):
                set_resources(cfg, ram_mb=0)

    def test_define_failure(self, cfg):
        from winbox.vm import VMState

        def mock_virsh(*args, check=True):
            if args[0] == "dumpxml":
                return _proc(stdout=SAMPLE_XML)
            if args[0] == "define":
                return _proc(returncode=1, stderr="permission denied")
            return _proc()

        with patch(_VIRSH, side_effect=mock_virsh), \
             patch(_VM) as vm_cls:
            vm_cls.return_value.state.return_value = VMState.SHUTOFF
            with pytest.raises(ResourceError, match="virsh define failed"):
                set_resources(cfg, cpus=4)


# ─── CLI ─────────────────────────────────────────────────────────────────


class TestCliStatus:
    def test_status_output(self, cfg):
        from winbox.cli import cli
        runner = CliRunner()
        info = {"ram_mb": 4096, "cpus": 4, "sockets": 1, "cores": 4, "threads": 1}
        with patch(_GET_RES, return_value=info), \
             patch("winbox.config.Config.load", return_value=cfg):
            result = runner.invoke(cli, ["resources", "status"])
        assert result.exit_code == 0
        assert "4096" in result.output
        assert "4" in result.output

    def test_status_error(self, cfg):
        from winbox.cli import cli
        runner = CliRunner()
        with patch(_GET_RES, side_effect=ResourceError("not found")), \
             patch("winbox.config.Config.load", return_value=cfg):
            result = runner.invoke(cli, ["resources", "status"])
        assert result.exit_code != 0


class TestCliSet:
    def test_set_success(self, cfg):
        from winbox.cli import cli
        runner = CliRunner()
        info = {"ram_mb": 8192, "cpus": 8, "sockets": 1, "cores": 8, "threads": 1}
        with patch(_SET_RES, return_value=info), \
             patch("winbox.config.Config.load", return_value=cfg):
            result = runner.invoke(cli, ["resources", "set", "--cpus", "8", "--ram", "8192"])
        assert result.exit_code == 0
        assert "updated" in result.output.lower()

    def test_set_no_args(self, cfg):
        from winbox.cli import cli
        runner = CliRunner()
        with patch("winbox.config.Config.load", return_value=cfg):
            result = runner.invoke(cli, ["resources", "set"])
        assert result.exit_code != 0

    def test_set_vm_running(self, cfg):
        from winbox.cli import cli
        runner = CliRunner()
        with patch(_SET_RES, side_effect=ResourceError("must be shut off")), \
             patch("winbox.config.Config.load", return_value=cfg):
            result = runner.invoke(cli, ["resources", "set", "--cpus", "4"])
        assert result.exit_code != 0
        assert "shut off" in result.output


# ─── MCP tools ───────────────────────────────────────────────────────────


class TestMcpResources:
    def test_get(self, cfg):
        from winbox.mcp._resources import vm_resources
        info = {"ram_mb": 4096, "cpus": 4, "sockets": 1, "cores": 4, "threads": 1}
        with patch("winbox.mcp._resources._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch(_GET_RES, return_value=info):
            result = json.loads(vm_resources())
        assert result["cpus"] == 4
        assert result["ram_mb"] == 4096

    def test_get_error(self, cfg):
        from winbox.mcp._resources import vm_resources
        with patch("winbox.mcp._resources._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch(_GET_RES, side_effect=ResourceError("boom")):
            result = vm_resources()
        assert "error" in result


class TestMcpResourcesSet:
    def test_set_success(self, cfg):
        from winbox.mcp._resources import vm_resources_set
        info = {"ram_mb": 8192, "cpus": 8, "sockets": 1, "cores": 8, "threads": 1}
        with patch("winbox.mcp._resources._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch(_SET_RES, return_value=info):
            result = json.loads(vm_resources_set(cpus=8, ram_mb=8192))
        assert result["status"] == "updated"
        assert result["cpus"] == 8

    def test_set_nothing(self, cfg):
        from winbox.mcp._resources import vm_resources_set
        with patch("winbox.mcp._resources._get_state", return_value=(cfg, MagicMock(), MagicMock())):
            result = vm_resources_set()
        assert "error" in result

    def test_set_vm_running(self, cfg):
        from winbox.mcp._resources import vm_resources_set
        with patch("winbox.mcp._resources._get_state", return_value=(cfg, MagicMock(), MagicMock())), \
             patch(_SET_RES, side_effect=ResourceError("must be shut off")):
            result = vm_resources_set(cpus=4)
        assert "error" in result
        assert "shut off" in result
