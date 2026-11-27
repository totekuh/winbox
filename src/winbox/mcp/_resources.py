"""MCP tools for VM resource management — CPU and RAM."""

from __future__ import annotations

import json as _json

from winbox.mcp import mcp
from winbox.mcp._common import _get_state


@mcp.tool()
def vm_resources() -> str:
    """Show current VM CPU and RAM allocation from the domain XML.

    Returns JSON with cpus, ram_mb, and topology (sockets/cores/threads).
    """
    from winbox.vm.resources import get_resources, ResourceError

    cfg, vm, ga = _get_state()
    try:
        info = get_resources(cfg)
    except ResourceError as e:
        return f"error: {e}"
    return _json.dumps(info)


@mcp.tool()
def vm_resources_set(cpus: int | None = None, ram_mb: int | None = None) -> str:
    """Change VM CPU and/or RAM allocation. VM must be shut off.

    Uses 1-socket topology (sockets=1, cores=N) to avoid Windows
    socket caps. Persists to winbox config for future setup runs.

    Args:
        cpus: Number of vCPUs (None to leave unchanged).
        ram_mb: RAM in megabytes (None to leave unchanged).
    """
    from winbox.vm.resources import set_resources, ResourceError

    cfg, vm, ga = _get_state()
    if cpus is None and ram_mb is None:
        return "error: specify cpus or ram_mb (or both)"
    try:
        info = set_resources(cfg, cpus=cpus, ram_mb=ram_mb)
    except ResourceError as e:
        return f"error: {e}"
    return _json.dumps({"status": "updated", **info})
