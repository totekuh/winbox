"""KVM routing mode — route host traffic through the Windows VM via IP forwarding.

Instead of a userland tunnel (ligolo-ng), this enables Windows IP routing on
the guest and adds kernel routes on the Linux host so traffic for target
subnets flows: host → virbr0 → Windows VM → VPN → internal network.
"""

from __future__ import annotations

import logging
import subprocess

from winbox.vm.guest import GuestAgent, GuestAgentError

logger = logging.getLogger(__name__)

_ROUTING_REG = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"

_ENABLE_ROUTING_PS = r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'IPEnableRouter' -Value 1
Set-Service -Name 'RemoteAccess' -StartupType Automatic
Start-Service -Name 'RemoteAccess' -ErrorAction SilentlyContinue
# Disable firewall on the KVM interface (Domain/Private/Public)
Set-NetFirewallProfile -All -Enabled False
""".strip()

_DISABLE_ROUTING_PS = r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'IPEnableRouter' -Value 0
Stop-Service -Name 'RemoteAccess' -Force -ErrorAction SilentlyContinue
Set-Service -Name 'RemoteAccess' -StartupType Disabled
""".strip()

_CHECK_ROUTING_PS = r"""
$v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'IPEnableRouter' -ErrorAction SilentlyContinue).IPEnableRouter
$svc = (Get-Service -Name 'RemoteAccess' -ErrorAction SilentlyContinue).Status
Write-Host "IPEnableRouter=$v"
Write-Host "RemoteAccess=$svc"
""".strip()


class KvmRoutingError(Exception):
    pass


def enable_routing(ga: GuestAgent) -> None:
    """Enable IP forwarding and RRAS on the Windows VM."""
    try:
        result = ga.exec_powershell(_ENABLE_ROUTING_PS, timeout=30)
        if result.exitcode != 0:
            raise KvmRoutingError(
                f"enable routing failed (exit {result.exitcode}): {result.stderr}"
            )
    except GuestAgentError as e:
        raise KvmRoutingError(f"enable routing: {e}") from e


def disable_routing(ga: GuestAgent) -> None:
    """Disable IP forwarding and stop RRAS on the Windows VM."""
    try:
        result = ga.exec_powershell(_DISABLE_ROUTING_PS, timeout=30)
        if result.exitcode != 0:
            raise KvmRoutingError(
                f"disable routing failed (exit {result.exitcode}): {result.stderr}"
            )
    except GuestAgentError as e:
        raise KvmRoutingError(f"disable routing: {e}") from e


def check_routing(ga: GuestAgent) -> dict:
    """Check IP forwarding state on the Windows VM.

    Returns dict with keys 'ip_forward' (bool) and 'rras_status' (str).
    """
    try:
        result = ga.exec_powershell(_CHECK_ROUTING_PS, timeout=15)
    except GuestAgentError as e:
        raise KvmRoutingError(f"check routing: {e}") from e

    info: dict = {"ip_forward": False, "rras_status": "unknown"}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("IPEnableRouter="):
            val = line.split("=", 1)[1].strip()
            info["ip_forward"] = val == "1"
        elif line.startswith("RemoteAccess="):
            info["rras_status"] = line.split("=", 1)[1].strip()
    return info


def add_host_route(subnet: str, gateway: str) -> None:
    """Add a Linux kernel route: subnet via gateway."""
    result = subprocess.run(
        ["sudo", "ip", "route", "add", subnet, "via", gateway],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        stderr = result.stderr.strip()
        if "File exists" in stderr:
            logger.info("route %s via %s already exists", subnet, gateway)
            return
        raise KvmRoutingError(f"ip route add {subnet} via {gateway}: {stderr}")


def remove_host_route(subnet: str) -> None:
    """Remove a Linux kernel route for subnet."""
    result = subprocess.run(
        ["sudo", "ip", "route", "del", subnet],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        stderr = result.stderr.strip()
        if "No such process" in stderr:
            logger.info("route %s already gone", subnet)
            return
        raise KvmRoutingError(f"ip route del {subnet}: {stderr}")


def list_host_routes(gateway: str) -> list[str]:
    """List subnets routed via the given gateway IP."""
    result = subprocess.run(
        ["ip", "route"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return []
    routes = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if "via" in parts:
            via_idx = parts.index("via")
            if via_idx + 1 < len(parts) and parts[via_idx + 1] == gateway:
                routes.append(parts[0])
    return routes
