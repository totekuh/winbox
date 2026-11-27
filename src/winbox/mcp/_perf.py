"""MCP tools for VM performance tuning — animations and visual effects."""

from __future__ import annotations

import json as _json

from winbox.mcp import mcp
from winbox.mcp._common import _ensure_vm_ready, _get_state, GuestAgentError


@mcp.tool()
def perf_disable() -> str:
    """Disable Windows animations, transparency, and visual effects.

    Sets the VM to "best performance" mode: all animations off, no
    transparency, zero menu delay, Cortana disabled. Restarts explorer
    to apply immediately.
    """
    from winbox.cli.perf import _DISABLE_PS

    cfg, vm, ga = _ensure_vm_ready()
    try:
        result = ga.exec_powershell(_DISABLE_PS, timeout=30)
    except GuestAgentError as e:
        return f"error: {e}"
    if "OK" in (result.stdout or ""):
        return _json.dumps({"status": "disabled", "detail": "visual effects off, best performance"})
    return f"error: unexpected output: {result.stdout}"


@mcp.tool()
def perf_enable() -> str:
    """Restore default Windows animations and visual effects."""
    from winbox.cli.perf import _ENABLE_PS

    cfg, vm, ga = _ensure_vm_ready()
    try:
        result = ga.exec_powershell(_ENABLE_PS, timeout=30)
    except GuestAgentError as e:
        return f"error: {e}"
    if "OK" in (result.stdout or ""):
        return _json.dumps({"status": "enabled", "detail": "visual effects restored to defaults"})
    return f"error: unexpected output: {result.stdout}"


@mcp.tool()
def perf_status() -> str:
    """Show current Windows visual effects settings.

    Returns JSON with VisualFXSetting, TaskbarAnimations, MenuShowDelay,
    EnableTransparency, AllowCortana, and UserPreferencesMask.
    """
    from winbox.cli.perf import _STATUS_PS, _parse_status

    cfg, vm, ga = _get_state()
    try:
        result = ga.exec_powershell(_STATUS_PS, timeout=15)
    except GuestAgentError as e:
        return f"error: {e}"
    info = _parse_status(result.stdout or "")
    return _json.dumps(info)
