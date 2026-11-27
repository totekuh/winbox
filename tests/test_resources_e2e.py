"""Live e2e tests for VM resource management.

Run explicitly:

    pytest -m integration tests/test_resources_e2e.py -v

Requires a winbox VM defined in libvirt (shut off for set tests).
"""

from __future__ import annotations

import pytest

from winbox.config import Config
from winbox.vm import VM, VMState
from winbox.vm.resources import get_resources, set_resources, ResourceError

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def cfg() -> Config:
    return Config.load()


@pytest.fixture(scope="module")
def vm(cfg) -> VM:
    v = VM(cfg)
    if v.state() == VMState.NOT_FOUND:
        pytest.skip("winbox VM not found")
    return v


class TestGetResourcesLive:
    def test_returns_valid_dict(self, cfg, vm):
        info = get_resources(cfg)
        assert info["cpus"] > 0
        assert info["ram_mb"] > 0
        assert info["sockets"] >= 1
        assert info["cores"] >= 1
        assert info["threads"] >= 1
        assert info["sockets"] * info["cores"] * info["threads"] == info["cpus"]


class TestSetResourcesLive:
    @pytest.fixture(autouse=True)
    def _require_shutoff(self, vm):
        if vm.state() != VMState.SHUTOFF:
            pytest.skip("VM must be shut off for set tests (run winbox down first)")

    def test_set_and_restore_cpus(self, cfg):
        original = get_resources(cfg)
        try:
            new_cpus = 2 if original["cpus"] != 2 else 4
            result = set_resources(cfg, cpus=new_cpus)
            assert result["cpus"] == new_cpus
            assert result["cores"] == new_cpus
            assert result["sockets"] == 1

            verify = get_resources(cfg)
            assert verify["cpus"] == new_cpus
        finally:
            set_resources(cfg, cpus=original["cpus"])
            restored = get_resources(cfg)
            assert restored["cpus"] == original["cpus"]

    def test_set_and_restore_ram(self, cfg):
        original = get_resources(cfg)
        try:
            new_ram = 2048 if original["ram_mb"] != 2048 else 4096
            result = set_resources(cfg, ram_mb=new_ram)
            assert result["ram_mb"] == new_ram

            verify = get_resources(cfg)
            assert verify["ram_mb"] == new_ram
        finally:
            set_resources(cfg, ram_mb=original["ram_mb"])
            restored = get_resources(cfg)
            assert restored["ram_mb"] == original["ram_mb"]

    def test_set_both(self, cfg):
        original = get_resources(cfg)
        try:
            result = set_resources(cfg, cpus=2, ram_mb=2048)
            assert result["cpus"] == 2
            assert result["ram_mb"] == 2048
        finally:
            set_resources(cfg, cpus=original["cpus"], ram_mb=original["ram_mb"])


class TestSetResourcesLiveNegative:
    def test_set_while_running_fails(self, cfg, vm):
        if vm.state() != VMState.RUNNING:
            pytest.skip("VM must be running for this test")
        with pytest.raises(ResourceError, match="must be shut off"):
            set_resources(cfg, cpus=2)

    def test_invalid_cpus(self, cfg, vm):
        if vm.state() != VMState.SHUTOFF:
            pytest.skip("VM must be shut off")
        with pytest.raises(ResourceError, match="cpus must be > 0"):
            set_resources(cfg, cpus=0)

    def test_invalid_ram(self, cfg, vm):
        if vm.state() != VMState.SHUTOFF:
            pytest.skip("VM must be shut off")
        with pytest.raises(ResourceError, match="ram_mb must be > 0"):
            set_resources(cfg, ram_mb=-1)
