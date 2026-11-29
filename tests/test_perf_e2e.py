"""Live e2e tests for VM performance tuning.

Run explicitly:

    pytest -m integration tests/test_perf_e2e.py -v

Requires a running winbox VM with guest agent.
"""

from __future__ import annotations

import json

import pytest

from winbox.config import Config
from winbox.vm import VM, GuestAgent, VMState

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def cfg() -> Config:
    return Config.load()


@pytest.fixture(scope="module")
def vm(cfg) -> VM:
    v = VM(cfg)
    if v.state() == VMState.NOT_FOUND:
        pytest.skip("winbox VM not found")
    if v.state() != VMState.RUNNING:
        pytest.skip("VM must be running (winbox up first)")
    return v


@pytest.fixture(scope="module")
def ga(cfg, vm) -> GuestAgent:
    g = GuestAgent(cfg)
    if not g.ping():
        pytest.skip("guest agent not responding")
    return g


class TestPerfDisableAndVerify:
    def test_disable(self, cfg, ga):
        from winbox.cli.perf import _DISABLE_PS, _STATUS_PS, _parse_status

        result = ga.exec_powershell(_DISABLE_PS, timeout=30)
        assert "OK" in (result.stdout or "")

        status = ga.exec_powershell(_STATUS_PS, timeout=15)
        info = _parse_status(status.stdout or "")
        assert info.get("VisualFXSetting") == "2"
        assert info.get("MenuShowDelay") == "0"
        assert info.get("EnableTransparency") == "0"


class TestPerfEnableAndVerify:
    def test_enable(self, cfg, ga):
        from winbox.cli.perf import _ENABLE_PS, _STATUS_PS, _parse_status

        result = ga.exec_powershell(_ENABLE_PS, timeout=30)
        assert "OK" in (result.stdout or "")

        status = ga.exec_powershell(_STATUS_PS, timeout=15)
        info = _parse_status(status.stdout or "")
        assert info.get("VisualFXSetting") == "1"
        assert info.get("MenuShowDelay") == "400"
        assert info.get("EnableTransparency") == "1"


class TestPerfStatusReturnsData:
    def test_status_parseable(self, cfg, ga):
        from winbox.cli.perf import _STATUS_PS, _parse_status

        result = ga.exec_powershell(_STATUS_PS, timeout=15)
        info = _parse_status(result.stdout or "")
        assert "VisualFXSetting" in info
        assert "MenuShowDelay" in info


class TestPerfIdempotency:
    def test_disable_twice(self, cfg, ga):
        from winbox.cli.perf import _DISABLE_PS, _STATUS_PS, _parse_status

        r1 = ga.exec_powershell(_DISABLE_PS, timeout=30)
        assert "OK" in (r1.stdout or "")
        r2 = ga.exec_powershell(_DISABLE_PS, timeout=30)
        assert "OK" in (r2.stdout or "")

        status = ga.exec_powershell(_STATUS_PS, timeout=15)
        info = _parse_status(status.stdout or "")
        assert info.get("VisualFXSetting") == "2"
        assert info.get("MenuShowDelay") == "0"

    def test_enable_twice(self, cfg, ga):
        from winbox.cli.perf import _ENABLE_PS, _STATUS_PS, _parse_status

        r1 = ga.exec_powershell(_ENABLE_PS, timeout=30)
        assert "OK" in (r1.stdout or "")
        r2 = ga.exec_powershell(_ENABLE_PS, timeout=30)
        assert "OK" in (r2.stdout or "")

        status = ga.exec_powershell(_STATUS_PS, timeout=15)
        info = _parse_status(status.stdout or "")
        assert info.get("VisualFXSetting") == "1"
        assert info.get("MenuShowDelay") == "400"
