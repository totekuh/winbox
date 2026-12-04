"""AD user account operations — enable, disable, reset-password, unlock."""

from __future__ import annotations

import json as _json

from winbox.ad import encode_password, require_server
from winbox.mcp import _common as _mcp_common
from winbox.mcp import mcp
from winbox.mcp._common import _format_exec_result, _guest_errors
from winbox.validate import check_ad_username


def _validate_sam(name: str) -> None:
    err = check_ad_username(name)
    if err:
        raise ValueError(err)


@mcp.tool()
def ad_user_enable(sam: str, timeout: int = 30) -> str:
    """Enable a domain user account.

    Args:
        sam: SAM account name to enable.
        timeout: Execution timeout in seconds.
    """
    from winbox.ps import ps_quote, render_ps

    cfg, vm, ga = _mcp_common._ensure_vm_ready()
    require_server(cfg)
    _validate_sam(sam)
    with _guest_errors(vm):
        result = ga.exec_powershell(
            render_ps("ad_user_enable", sam=ps_quote(sam)),
            timeout=timeout,
        )
    if result.exitcode != 0:
        return _format_exec_result(result)
    return _json.dumps({"sam": sam, "enabled": True})


@mcp.tool()
def ad_user_disable(sam: str, timeout: int = 30) -> str:
    """Disable a domain user account.

    Args:
        sam: SAM account name to disable.
        timeout: Execution timeout in seconds.
    """
    from winbox.ps import ps_quote, render_ps

    cfg, vm, ga = _mcp_common._ensure_vm_ready()
    require_server(cfg)
    _validate_sam(sam)
    with _guest_errors(vm):
        result = ga.exec_powershell(
            render_ps("ad_user_disable", sam=ps_quote(sam)),
            timeout=timeout,
        )
    if result.exitcode != 0:
        return _format_exec_result(result)
    return _json.dumps({"sam": sam, "disabled": True})


@mcp.tool()
def ad_user_reset_password(sam: str, password: str, timeout: int = 30) -> str:
    """Reset the password for a domain user account.

    Args:
        sam: SAM account name.
        password: New password.
        timeout: Execution timeout in seconds.
    """
    from winbox.ps import ps_quote, render_ps

    cfg, vm, ga = _mcp_common._ensure_vm_ready()
    require_server(cfg)
    _validate_sam(sam)
    pass_b64 = encode_password(password)
    with _guest_errors(vm):
        result = ga.exec_powershell(
            render_ps("ad_user_reset_password", sam=ps_quote(sam), pass_b64=pass_b64),
            timeout=timeout,
        )
    if result.exitcode != 0:
        return _format_exec_result(result)
    return _json.dumps({"sam": sam, "password_reset": True})


@mcp.tool()
def ad_user_unlock(sam: str, timeout: int = 30) -> str:
    """Unlock a locked-out domain user account.

    Args:
        sam: SAM account name to unlock.
        timeout: Execution timeout in seconds.
    """
    from winbox.ps import ps_quote, render_ps

    cfg, vm, ga = _mcp_common._ensure_vm_ready()
    require_server(cfg)
    _validate_sam(sam)
    with _guest_errors(vm):
        result = ga.exec_powershell(
            render_ps("ad_user_unlock", sam=ps_quote(sam)),
            timeout=timeout,
        )
    if result.exitcode != 0:
        return _format_exec_result(result)
    return _json.dumps({"sam": sam, "unlocked": True})
