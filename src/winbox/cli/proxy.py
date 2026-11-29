"""Chisel SOCKS5 proxy — route traffic through the VM's network stack."""

from __future__ import annotations

import shutil
import time

import click

from winbox.cli import console
from winbox.config import Config
from winbox.proxy import CHISEL_VM_PATH, DEFAULT_PORT, DEFAULT_SOCKS_PORT
from winbox.vm import VM, GuestAgent, GuestAgentError, VMState


@click.group("proxy")
def proxy() -> None:
    """SOCKS5 proxy through the VM via chisel."""
    pass


@proxy.command("up")
@click.option("--port", "-p", default=DEFAULT_PORT, help="Chisel server port on host.")
@click.option("--socks-port", "-s", default=DEFAULT_SOCKS_PORT, help="SOCKS5 listen port on host.")
@click.pass_context
def proxy_up(ctx: click.Context, port: int, socks_port: int) -> None:
    """Start chisel server on host and client on VM, exposing SOCKS5."""
    from winbox.proxy import server

    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    if vm.state() != VMState.RUNNING:
        console.print(f"[red][-][/] VM not running (state: {vm.state().value})")
        raise SystemExit(1)

    try:
        server.find_chisel()
    except server.ChiselNotFound as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    # Upload chisel.exe to VM if missing
    try:
        check = ga.exec(
            f'if exist "{CHISEL_VM_PATH}" (echo OK) else (echo MISSING)',
            timeout=10,
        )
        if "MISSING" in check.stdout:
            console.print("[blue][*][/] Uploading chisel.exe to VM...")
            _upload_chisel(cfg, ga)
    except GuestAgentError as e:
        console.print(f"[red][-][/] Cannot check/upload chisel: {e}")
        raise SystemExit(1)

    # Start server on host
    console.print("[blue][*][/] Starting chisel server...")
    try:
        pid = server.start(cfg, port)
    except server.ChiselError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    console.print(f"[green][+][/] Server running (PID {pid}, port {port})")

    # Kill any existing client on VM
    try:
        ga.exec("taskkill /im chisel.exe /f 2>nul", timeout=10)
    except GuestAgentError:
        pass
    time.sleep(0.5)

    # Start client on VM
    console.print("[blue][*][/] Starting chisel client on VM...")
    try:
        ga.exec_argv_detached(
            CHISEL_VM_PATH,
            ["client", f"{cfg.host_ip}:{port}", f"R:{socks_port}:socks"],
        )
    except GuestAgentError as e:
        console.print(f"[red][-][/] Failed to start client: {e}")
        raise SystemExit(1)

    time.sleep(2)
    console.print(f"[green][+][/] SOCKS5 proxy ready at 127.0.0.1:{socks_port}")


def _upload_chisel(cfg: Config, ga: GuestAgent) -> None:
    """Upload chisel.exe from host to VM via shared dir."""
    chisel_src = _find_chisel_exe()
    if not chisel_src:
        console.print("[red][-][/] chisel.exe (Windows binary) not found. Download it first.")
        raise SystemExit(1)
    import shutil as _shutil

    dest = cfg.shared_dir / "chisel.exe"
    cfg.shared_dir.mkdir(parents=True, exist_ok=True)
    _shutil.copy2(chisel_src, dest)
    ga.exec(f"copy Z:\\chisel.exe {CHISEL_VM_PATH}", timeout=30)
    console.print("[green][+][/] chisel.exe uploaded")


def _find_chisel_exe():
    """Find chisel.exe Windows binary on disk."""
    from pathlib import Path

    candidates = [
        Path("/tmp/chisel.exe"),
        Path.home() / "tools" / "chisel.exe",
        Path.home() / "tools" / "chisel" / "chisel.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


@proxy.command("down")
@click.pass_context
def proxy_down(ctx: click.Context) -> None:
    """Stop the SOCKS5 proxy — kill server and client."""
    from winbox.proxy import server

    cfg: Config = ctx.obj["cfg"]
    ga = GuestAgent(cfg)

    # Kill client on VM
    try:
        ga.exec("taskkill /im chisel.exe /f 2>nul", timeout=10)
        console.print("[green][+][/] Client killed")
    except GuestAgentError:
        pass

    # Stop server on host
    if server.stop(cfg):
        console.print("[green][+][/] Server stopped")
    else:
        console.print("[dim]Server was not running[/]")


@proxy.command("status")
@click.pass_context
def proxy_status(ctx: click.Context) -> None:
    """Show SOCKS5 proxy state."""
    from winbox.proxy import server

    cfg: Config = ctx.obj["cfg"]
    pid = server.is_running(cfg)

    if not pid:
        console.print("[dim]Proxy not active (server not running)[/]")
        return

    console.print(f"[green][+][/] Server running (PID {pid})")

    ga = GuestAgent(cfg)
    try:
        result = ga.exec("tasklist /fo csv /nh", timeout=10)
        if "chisel" in result.stdout.lower():
            console.print("[green][+][/] Client running on VM")
        else:
            console.print("[yellow][!][/] Client not running on VM")
    except GuestAgentError:
        console.print("[yellow][!][/] Cannot check VM client (agent unreachable)")


REGISTER = ("Network", [proxy])
