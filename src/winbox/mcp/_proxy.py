"""MCP tools for chisel SOCKS5 proxy."""

from __future__ import annotations

import json as _json
import time

from winbox.mcp import mcp
from winbox.mcp._common import GuestAgentError, _ensure_vm_ready, _get_state
from winbox.proxy import CHISEL_VM_PATH, DEFAULT_PORT, DEFAULT_SOCKS_PORT


@mcp.tool()
def proxy_up(port: int = DEFAULT_PORT, socks_port: int = DEFAULT_SOCKS_PORT) -> str:
    """Start a SOCKS5 proxy through the VM via chisel.

    Launches chisel server on the host and chisel client on the VM.
    Traffic through the proxy routes via the VM's network stack.

    Args:
        port: Chisel server port on host (default 8443).
        socks_port: SOCKS5 listen port on host (default 1080).
    """
    from winbox.proxy import server

    cfg, vm, ga = _ensure_vm_ready()

    try:
        server.find_chisel()
    except server.ChiselNotFound as e:
        return f"error: {e}"

    # Upload chisel.exe if missing
    try:
        check = ga.exec(
            f'if exist "{CHISEL_VM_PATH}" (echo OK) else (echo MISSING)',
            timeout=10,
        )
        if "MISSING" in check.stdout:
            import shutil

            from winbox.cli.proxy import _find_chisel_exe

            chisel_src = _find_chisel_exe()
            if not chisel_src:
                return "error: chisel.exe (Windows binary) not found on host"
            dest = cfg.shared_dir / "chisel.exe"
            cfg.shared_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(chisel_src, dest)
            ga.exec(f"copy Z:\\chisel.exe {CHISEL_VM_PATH}", timeout=30)
    except GuestAgentError as e:
        return f"error: checking/uploading chisel: {e}"

    # Start server
    try:
        pid = server.start(cfg, port)
    except server.ChiselError as e:
        return f"error: server: {e}"

    # Kill old client, start new
    try:
        ga.exec("taskkill /im chisel.exe /f 2>nul", timeout=10)
    except GuestAgentError:
        pass
    time.sleep(0.5)

    try:
        ga.exec_argv_detached(
            CHISEL_VM_PATH,
            ["client", f"{cfg.host_ip}:{port}", f"R:{socks_port}:socks"],
        )
    except GuestAgentError as e:
        return f"error: failed to start client: {e}"

    time.sleep(2)
    return _json.dumps(
        {
            "status": "proxy_up",
            "server_pid": pid,
            "port": port,
            "socks": f"socks5://127.0.0.1:{socks_port}",
        }
    )


@mcp.tool()
def proxy_down() -> str:
    """Stop the SOCKS5 proxy — kill server and client."""
    from winbox.proxy import server

    cfg, vm, ga = _get_state()
    results = []

    try:
        ga.exec("taskkill /im chisel.exe /f 2>nul", timeout=10)
        results.append("client killed")
    except GuestAgentError:
        results.append("client not running or VM unreachable")

    if server.stop(cfg):
        results.append("server stopped")
    else:
        results.append("server was not running")

    return _json.dumps({"status": "proxy_down", "details": results})


@mcp.tool()
def proxy_status() -> str:
    """Show SOCKS5 proxy state — server and client."""
    from winbox.proxy import server

    cfg, vm, ga = _get_state()
    pid = server.is_running(cfg)

    status = {
        "server_running": pid is not None,
        "server_pid": pid,
        "client_running": False,
    }

    if pid:
        try:
            result = ga.exec("tasklist /fo csv /nh", timeout=10)
            status["client_running"] = "chisel" in result.stdout.lower()
        except GuestAgentError:
            status["client_error"] = "VM unreachable"

    return _json.dumps(status)
