"""VM lifecycle commands — up, down, suspend, destroy, status, snapshot, restore, vnc."""

from __future__ import annotations

import shutil
import subprocess
import time

import click
from rich.markup import escape

from winbox.cli import console, ensure_running, needs_vm
from winbox.config import Config
from winbox.vm import VM, GuestAgent, GuestAgentError, VMState


def _graceful_shutdown(vm: VM, ga: GuestAgent, *, timeout: int = 60) -> None:
    """Shut the VM down cleanly, force-stop on timeout. No-op if already off."""
    if vm.state() != VMState.RUNNING:
        return

    if ga.ping():
        ga.shutdown()
    else:
        vm.shutdown()

    elapsed = 0
    while vm.state() == VMState.RUNNING:
        time.sleep(2)
        elapsed += 2
        if elapsed >= timeout:
            console.print("[yellow][!][/] Graceful shutdown timeout, forcing...")
            vm.force_stop()
            break


@click.command()
@click.option(
    "--reboot",
    "-r",
    is_flag=True,
    help="If the VM is already running, shut it down first and start it again.",
)
@click.pass_context
def up(ctx: click.Context, reboot: bool) -> None:
    """Start or resume the VM."""
    # Stays raw (no @needs_vm): --reboot must inspect state and shut the VM
    # down BEFORE the auto-start path runs. The decorator runs ensure_running
    # first, which would defeat the reboot semantics.
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    if reboot and vm.state() == VMState.RUNNING:
        console.print("[blue][*][/] Rebooting VM — shutting down first...")
        _graceful_shutdown(vm, ga)
        console.print("[green][+][/] VM stopped, restarting...")

    ensure_running(vm, ga, cfg)

    ip = vm.ip()
    if ip:
        console.print(f"[blue][*][/] IP: {ip}")
    console.print("[green][+][/] VM is up")


@click.command()
@click.option(
    "--force",
    "-f",
    is_flag=True,
    help="Hard power-off (virsh destroy) instead of a graceful shutdown. "
    "Works when the VM is paused or wedged.",
)
@click.pass_context
def down(ctx: click.Context, force: bool) -> None:
    """Shut down the VM.

    Without --force this asks the guest to shut down cleanly, which needs a
    running, agent-responsive guest. --force yanks the power (virsh destroy)
    and also works on a paused or unresponsive VM.
    """
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    state = vm.state()

    # Only RUNNING and PAUSED have a live QEMU process for `destroy` to kill;
    # SHUTOFF/SAVED/NOT_FOUND have nothing to power off.
    if force:
        if state not in (VMState.RUNNING, VMState.PAUSED):
            console.print(f"[yellow][!][/] VM is not running (state: {state.value})")
            return
        console.print("[blue][*][/] Forcing VM power-off...")
        vm.force_stop()
        console.print("[green][+][/] VM powered off")
        return

    if state != VMState.RUNNING:
        msg = f"[yellow][!][/] VM is not running (state: {state.value})"
        if state == VMState.PAUSED:
            msg += " — use [bold]winbox down --force[/] to power it off"
        console.print(msg)
        return

    try:
        from winbox.tunnel import proxy as _tun_proxy

        if _tun_proxy.is_running(cfg):
            from winbox.tunnel import api as _tun_api

            console.print("[blue][*][/] Tearing down tunnel...")
            try:
                _tok = _tun_api.auth(cfg)
                for _ag in _tun_api.agents(cfg, _tok):
                    _aid = _ag.get("id") or _ag.get("ID")
                    if _aid is not None and _ag.get("Running"):
                        _tun_api.stop_tunnel(cfg, _tok, _aid)
            except Exception:
                pass
            try:
                ga.exec("taskkill /im ligolo-agent.exe /f 2>nul", timeout=10)
            except GuestAgentError:
                pass
            _tun_proxy.stop(cfg)
            console.print("[green][+][/] Tunnel torn down")
    except ImportError:
        pass

    console.print("[blue][*][/] Shutting down VM...")
    _graceful_shutdown(vm, ga)
    console.print("[green][+][/] VM stopped")


@click.command()
@click.pass_context
def suspend(ctx: click.Context) -> None:
    """Save VM state to disk for instant resume."""
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)

    state = vm.state()
    if state != VMState.RUNNING:
        console.print(f"[yellow][!][/] VM is not running (state: {state.value})")
        return

    console.print("[blue][*][/] Saving VM state...")
    vm.suspend()
    console.print("[green][+][/] VM state saved — resume with [bold]winbox up[/]")


@click.command()
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation.")
@click.pass_context
def destroy(ctx: click.Context, yes: bool) -> None:
    """Delete the VM and all its storage."""
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)

    if not vm.exists():
        console.print(f"[yellow][!][/] VM '{cfg.vm_name}' does not exist")
        return

    if not yes and not click.confirm("Destroy VM and all storage?", default=False):
        console.print("Aborted.")
        return

    console.print("[blue][*][/] Destroying VM and all storage...")
    vm.destroy()

    # Wipe the job ledger — entries referencing guest PIDs are now meaningless,
    # and leaving them makes `winbox jobs list` report stale RUNNING jobs after
    # the next setup. missing_ok=True makes this safe if the file was already
    # gone (race with a concurrent process, or never existed).
    cfg.jobs_file.unlink(missing_ok=True)
    # The flock sibling file (added with the JobStore lock work) accumulates
    # if not cleaned up alongside jobs.json itself.
    jobs_lock = cfg.jobs_file.parent / (cfg.jobs_file.name + ".lock")
    jobs_lock.unlink(missing_ok=True)

    console.print("[green][+][/] VM destroyed")


@click.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show VM state, IP, and resource usage."""
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    state = vm.state()
    state_color = {
        VMState.RUNNING: "green",
        VMState.SHUTOFF: "red",
        VMState.PAUSED: "yellow",
        VMState.SAVED: "yellow",
    }.get(state, "white")

    console.print(f"[bold]winbox status[/]")
    console.print("\u2500" * 32)
    console.print(f"  VM:      [bold]{cfg.vm_name}[/]")
    # Which Windows this is decides the install layout, the VirtIO drivers,
    # and how Defender behaves — with two possible images it should not take
    # a config-file read to find out which one is on disk.
    console.print(f"  OS:      {cfg.vm_os}")
    console.print(f"  State:   [{state_color}]{state.value}[/]")

    if state == VMState.RUNNING:
        ip = vm.ip()
        if ip:
            console.print(f"  IP:      {ip}")
        agent_status = "[green]responding[/]" if ga.ping() else "[red]not responding[/]"
        console.print(f"  Agent:   {agent_status}")

    disk = vm.disk_usage()
    if disk is not None:
        from winbox.utils import human_size

        console.print(f"  Disk:    {human_size(disk)}")

    if cfg.tools_dir.exists():
        tool_count = sum(
            1 for f in cfg.tools_dir.iterdir() if f.is_file() and not f.name.startswith(".")
        )
        console.print(f"  Tools:   {tool_count} files")

    if cfg.loot_dir.exists():
        loot_count = sum(
            1
            for f in cfg.loot_dir.rglob("*")
            if f.is_file() and not f.is_relative_to(cfg.jobs_log_dir)
        )
        console.print(f"  Loot:    {loot_count} files")

    snaps = vm.snapshot_list()
    console.print(f"  Snaps:   {len(snaps)}")
    console.print("\u2500" * 32)


@click.command()
@click.argument("name", required=False)
@click.pass_context
def snapshot(ctx: click.Context, name: str | None) -> None:
    """Create a named VM snapshot, or list existing ones if no name is given.

    Shuts the VM down first if it's running — internal qcow2 snapshots
    of a live VM with UEFI/pflash are unreliable, and virsh refuses them.
    """
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    if not vm.exists():
        console.print("[red][-][/] VM not found")
        raise SystemExit(1)

    if name is None:
        snaps = vm.snapshot_list()
        if not snaps:
            console.print("[yellow][!][/] No snapshots")
            return
        console.print(f"[bold]Snapshots ({len(snaps)}):[/]")
        for s in snaps:
            console.print(f"  {s}")
        return

    if vm.state() == VMState.RUNNING:
        console.print("[blue][*][/] VM is running — shutting down before snapshot...")
        _graceful_shutdown(vm, ga)
        console.print("[green][+][/] VM stopped")

    console.print(f"[blue][*][/] Creating snapshot '{escape(name)}'...")
    try:
        vm.snapshot_create(name)
    except Exception as e:
        console.print(f"[red][-][/] Failed to create snapshot '{escape(name)}':")
        console.print(f"    {e}", markup=False, highlight=False)
        raise SystemExit(1)
    console.print(f"[green][+][/] Snapshot '{escape(name)}' created")


@click.command()
@click.argument("name")
@click.pass_context
def restore(ctx: click.Context, name: str) -> None:
    """Restore the VM to a named snapshot."""
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    console.print(f"[blue][*][/] Restoring snapshot '{escape(name)}'...")
    try:
        vm.snapshot_revert(name)
    except Exception:
        console.print(f"[red][-][/] Failed to restore snapshot '{escape(name)}'")
        raise SystemExit(1)
    console.print(f"[green][+][/] Restored to '{escape(name)}'")

    if vm.state() == VMState.RUNNING:
        console.print("[blue][*][/] Waiting for guest agent...")
        try:
            ga.wait(timeout=60)
        except GuestAgentError:
            console.print("[yellow][!][/] Guest agent not responding after restore")


@click.command()
@needs_vm()
def vnc(cfg: Config, vm: VM, ga: GuestAgent) -> None:
    """Open the VM display with auto-resize via remote-viewer (SPICE)."""
    import signal

    from winbox.vm.virsh import virsh_run

    if not shutil.which("remote-viewer"):
        console.print(
            "[red][-][/] remote-viewer not found. Install with: [bold]apt install virt-viewer[/]"
        )
        raise SystemExit(1)

    # Kill any existing SPICE viewers — SPICE allows only one client.
    for proc_name in ("remote-viewer", "virt-manager"):
        result = subprocess.run(
            ["pkill", "-f", proc_name],
            capture_output=True,
            check=False,
        )

    result = virsh_run("domdisplay", cfg.vm_name)
    display_uri = result.stdout.strip()
    console.print(f"[blue][*][/] Opening remote-viewer ({display_uri})")
    subprocess.Popen(
        ["remote-viewer", display_uri],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    console.print("[green][+][/] remote-viewer launched")


REGISTER = ("VM Lifecycle", [up, down, suspend, destroy, status, snapshot, restore, vnc])
