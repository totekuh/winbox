"""VM resource management — view and change CPU/RAM allocation."""

from __future__ import annotations

import click

from winbox.cli import console
from winbox.config import Config
from winbox.vm import VM, VMState


@click.group("resources")
def resources() -> None:
    """View or change VM CPU and RAM allocation."""
    pass


@resources.command("status")
@click.pass_context
def resources_status(ctx: click.Context) -> None:
    """Show current CPU and RAM allocation."""
    from winbox.vm.resources import ResourceError, get_resources

    cfg: Config = ctx.obj["cfg"]
    try:
        info = get_resources(cfg)
    except ResourceError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    console.print(
        f"  CPUs:    {info['cpus']}  (topology: {info['sockets']}s × {info['cores']}c × {info['threads']}t)"
    )
    console.print(f"  RAM:     {info['ram_mb']} MB ({info['ram_mb'] // 1024} GB)")


@resources.command("set")
@click.option("--cpus", type=int, default=None, help="Number of vCPUs.")
@click.option("--ram", type=int, default=None, help="RAM in MB.")
@click.pass_context
def resources_set(ctx: click.Context, cpus: int | None, ram: int | None) -> None:
    """Change CPU and/or RAM allocation (VM must be shut off)."""
    from winbox.vm.resources import ResourceError, set_resources

    cfg: Config = ctx.obj["cfg"]

    if cpus is None and ram is None:
        console.print("[red][-][/] Specify --cpus and/or --ram")
        raise SystemExit(1)

    try:
        info = set_resources(cfg, cpus=cpus, ram_mb=ram)
    except ResourceError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    console.print(f"[green][+][/] Resources updated:")
    console.print(
        f"  CPUs:    {info['cpus']}  (topology: {info['sockets']}s × {info['cores']}c × {info['threads']}t)"
    )
    console.print(f"  RAM:     {info['ram_mb']} MB ({info['ram_mb'] // 1024} GB)")


REGISTER = ("VM Lifecycle", [resources])
