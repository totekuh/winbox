"""Live e2e tests for KVM routing tunnel mode.

Requires root (for host routes) and a running winbox VM with guest agent.

    sudo pytest -m integration tests/test_tunnel_kvm_e2e.py -v
"""
from __future__ import annotations

import os
import subprocess

import pytest

from winbox.config import Config
from winbox.vm import VM, GuestAgent, VMState
from winbox.tunnel.kvm import (
    enable_routing,
    disable_routing,
    check_routing,
    add_host_route,
    remove_host_route,
    list_host_routes,
)

pytestmark = pytest.mark.integration

_KVM_TEST_SUBNET = "203.0.113.0/24"
_KVM_TEST_HOST = "203.0.113.1"


def _skip_no_root():
    if os.geteuid() != 0:
        pytest.skip("requires root")


@pytest.fixture(scope="module")
def cfg(bootstrapped_vm) -> Config:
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


class TestKvmFullCycle:
    def test_enable_check_route_disable_clean(self, cfg, vm, ga):
        _skip_no_root()
        vm_ip = vm.ip()
        if not vm_ip:
            pytest.skip("VM has no IP")

        try:
            enable_routing(ga)
            info = check_routing(ga)
            assert info["ip_forward"] is True

            add_host_route(_KVM_TEST_SUBNET, vm_ip)

            result = subprocess.run(
                ["ip", "route", "get", _KVM_TEST_HOST],
                capture_output=True, text=True,
            )
            assert vm_ip in result.stdout, (
                f"kernel route for {_KVM_TEST_HOST} should go via {vm_ip}"
            )

            routes = list_host_routes(vm_ip)
            assert _KVM_TEST_SUBNET in routes

            disable_routing(ga)
            info = check_routing(ga)
            assert info["ip_forward"] is False

            remove_host_route(_KVM_TEST_SUBNET)
            routes = list_host_routes(vm_ip)
            assert _KVM_TEST_SUBNET not in routes
        finally:
            try:
                disable_routing(ga)
            except Exception:
                pass
            subprocess.run(
                ["sudo", "ip", "route", "del", _KVM_TEST_SUBNET],
                capture_output=True,
            )

    def test_enable_routing_idempotent(self, cfg, vm, ga):
        _skip_no_root()
        try:
            enable_routing(ga)
            enable_routing(ga)
            info = check_routing(ga)
            assert info["ip_forward"] is True
        finally:
            try:
                disable_routing(ga)
            except Exception:
                pass

    def test_disable_routing_idempotent(self, cfg, vm, ga):
        _skip_no_root()
        disable_routing(ga)
        disable_routing(ga)
        info = check_routing(ga)
        assert info["ip_forward"] is False
