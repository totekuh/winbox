"""winbox CLI — click entry point.

Output color contract (used across every cli/*.py module):

    [green][+][/]  -- success / positive state / completed action
    [red][-][/]    -- error / failure
    [yellow][!][/] -- warning / inconsistent state the user should fix
    [blue][*][/]   -- action in progress ("Doing X...")
    [dim]·[/]      -- neutral status info (e.g. "Registered: no" — not on,
                       but also not a problem; user just hasn't enabled it)

Reserve [yellow][!][/] for actual problems. A status command reporting
"feature not enabled" should use [dim]·[/], not yellow — yellow implies
something is wrong, and routine off-states are not.

Exit-path contract:

    click.BadParameter / click.UsageError / click.ClickException
        for ARGUMENT-SHAPE problems (bad address, missing required input,
        mutually exclusive flags). Click renders them with "Error: " and
        the standard usage hint -- the right UX for a user typo.

    raise SystemExit(rc)
        for RUNTIME failures (VM not running, GA unreachable, action failed
        on the guest) and for propagating a guest exit code (exec, msi).
        SystemExit is silent -- we've already printed our own [red][-][/]
        line with the diagnostic.
"""

from __future__ import annotations

import functools
import time

import click
from rich.console import Console

from winbox.config import Config
from winbox.vm import VM, GuestAgent, GuestAgentError, VMState

console = Console()


def needs_vm(*, auto_start: bool = True):
    """Decorator: inject ``(cfg, vm, ga)`` and gate on VM state.

    Replaces the four lines every command used to repeat::

        cfg: Config = ctx.obj["cfg"]
        vm = VM(cfg)
        ga = GuestAgent(cfg)
        ensure_running(vm, ga, cfg)

    Two flavors:

      * ``auto_start=True`` (default) -- the previous ``ensure_running``
        path: starts/resumes the VM if it's down, mounts Z:, brings up
        sshd. Use for commands that perform actions and don't mind
        modifying VM state to do their work.

      * ``auto_start=False`` -- just checks ``vm.state() == RUNNING`` and
        bails with a clean error otherwise. Use for diagnostic-only
        commands that should NOT silently boot the VM (kdbg, net
        status, status read-outs).

    Usage::

        @cli.command()
        @needs_vm(auto_start=True)
        def my_command(cfg, vm, ga):
            ...
    """

    def decorator(fn):
        @functools.wraps(fn)
        @click.pass_context
        def wrapped(ctx, *args, **kwargs):
            cfg: Config = ctx.obj["cfg"]
            vm = VM(cfg)
            ga = GuestAgent(cfg)
            # A group callback that is only dispatching must not touch the VM:
            # click runs it before the subcommand, so `winbox eventlogs clear
            # --help` would boot and wait on the guest just to print help. The
            # subcommand carries its own @needs_vm and will do this itself.
            if ctx.invoked_subcommand is not None:
                return fn(cfg, vm, ga, *args, **kwargs)
            if auto_start:
                ensure_running(vm, ga, cfg)
            else:
                state = vm.state()
                # PAUSED is accepted, not only RUNNING: a kdbg attach freezes
                # the vcpus (libvirt reports "paused"), and the read-only
                # diagnostic commands behind auto_start=False read that frozen
                # guest fine. The MCP mirrors (kdbg_user_lm, kdbg_read_va) and
                # the other CLI readers (inspect, threads, snapshots) already
                # allow paused; this gate was the lone holdout and locked those
                # commands out of the exact state they exist to inspect.
                if state not in (VMState.RUNNING, VMState.PAUSED):
                    # The VM being off isn't a problem we caused — it's just a
                    # precondition the user has to meet — so red[-] (genuine
                    # error blocking the action).
                    console.print(
                        f"[red][-][/] VM is not running (state: {state.value}). "
                        "Run [bold]winbox up[/] first."
                    )
                    raise SystemExit(1)
            return fn(cfg, vm, ga, *args, **kwargs)

        return wrapped

    return decorator


def ensure_running(vm: VM, ga: GuestAgent, cfg: Config) -> None:
    """Make sure the VM is running and guest agent responding."""
    state = vm.state()

    if state == VMState.NOT_FOUND:
        console.print("[red][-][/] VM not found. Run [bold]winbox setup[/] first.")
        raise SystemExit(1)

    if state == VMState.RUNNING:
        if not ga.ping():
            console.print("[blue][*][/] Waiting for guest agent...")
            try:
                ga.wait(timeout=60)
            except GuestAgentError:
                console.print("[red][-][/] Guest agent not responding. Is the VM healthy?")
                raise SystemExit(1)
        _ensure_z_drive(ga)
        _ensure_sshd_running(ga)
        return

    if state == VMState.SHUTOFF:
        console.print("[blue][*][/] VM is off, starting...")
        vm.start()
    elif state == VMState.PAUSED:
        console.print("[blue][*][/] VM is paused, resuming...")
        vm.resume()
    elif state == VMState.SAVED:
        console.print("[blue][*][/] Restoring saved VM state...")
        vm.start()
    else:
        console.print(f"[red][-][/] VM is in unexpected state: {state.value}")
        raise SystemExit(1)

    console.print("[blue][*][/] Waiting for guest agent...")
    try:
        ga.wait(timeout=120)
    except GuestAgentError:
        console.print("[red][-][/] Guest agent not responding. Is the VM healthy?")
        raise SystemExit(1)
    _ensure_z_drive(ga)
    _ensure_sshd_running(ga)
    console.print("[green][+][/] VM ready")


def reboot_and_wait(
    cfg: Config,
    ga: GuestAgent,
    *,
    msg: str = "Rebooting VM...",
    wait_timeout: int = 120,
) -> None:
    """Reboot the VM and wait for the guest agent + Z: drive to come back.

    Used by commands that flip kernel-level state (av disable, applocker
    disable, domain join/leave) where the change only takes effect after
    a fresh boot. The exact 14-line shape used to be inlined in 4 places;
    this is the canonical version.

    Raises ``SystemExit(1)`` if the GA never comes back. Callers don't
    need to wrap.
    """
    console.print(f"[blue][*][/] {msg}")
    try:
        # Expected to fail mid-call: the VM dies before GA can ACK.
        ga.exec("shutdown /r /t 0", timeout=10)
    except Exception:
        pass

    time.sleep(10)
    console.print("[blue][*][/] Waiting for VM to come back...")
    try:
        ga.wait(timeout=wait_timeout)
        _ensure_z_drive(ga)
        _wait_for_stable_agent(ga)
    except GuestAgentError:
        console.print("[yellow][!][/] Guest agent not responding after reboot")
        console.print(f"    Check with: virsh console {cfg.vm_name}")
        raise SystemExit(1)


def _wait_for_stable_agent(ga: GuestAgent, *, checks: int = 3, gap: float = 1.0) -> None:
    """Wait until the agent answers *consistently*, not just once.

    The first ping after a reboot is not proof the guest has settled: the
    agent has repeatedly come up, answered, and dropped again seconds later,
    so the command issued right after a reboot died with "QEMU guest agent is
    not connected". Requiring several consecutive answers closes most of that
    window.

    Best-effort — a guest that never stabilises is left to the caller's own
    error handling rather than being failed here, because by this point the
    reboot itself has already succeeded.
    """
    consecutive = 0
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if ga.ping():
            consecutive += 1
            if consecutive >= checks:
                return
        else:
            consecutive = 0
        time.sleep(gap)


def _ensure_z_drive(ga: GuestAgent) -> None:
    """Verify the VirtIO-FS Z: drive is accessible (VirtioFsSvc auto-mounts it)."""
    # Kick the service in case it hasn't started yet
    try:
        ga.exec("net start VirtioFsSvc", timeout=10)
    except Exception:
        pass

    for _ in range(15):
        try:
            result = ga.exec("dir Z:", timeout=5)
            if result.exitcode == 0:
                return
        except Exception:
            pass
        time.sleep(1)
    console.print("[yellow][!][/] Z: drive may not be ready")


def _ensure_sshd_running(ga: GuestAgent) -> None:
    """Start sshd if it's not running."""
    try:
        ga.exec("net start sshd", timeout=10)
    except Exception:
        pass  # Best effort — ssh will fail with a clear error if sshd is down


# ─── CLI Group ───────────────────────────────────────────────────────────────


class GroupedCli(click.Group):
    """Click Group that renders commands in labeled sections in --help.

    New top-level commands that aren't listed in SECTIONS fall into an "Other"
    bucket — that's a loud signal to add them here rather than a silent drop.
    """

    # Filled by _discover_and_register() below; placeholder so the help
    # formatter's reference is well-defined even before discovery runs.
    SECTIONS: list[tuple[str, list[str]]] = []

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands: dict[str, click.Command] = {}
        for name in self.list_commands(ctx):
            cmd = self.get_command(ctx, name)
            if cmd is None or cmd.hidden:
                continue
            commands[name] = cmd

        listed: set[str] = set()
        for section, names in self.SECTIONS:
            rows: list[tuple[str, str]] = []
            for name in names:
                cmd = commands.get(name)
                if cmd is None:
                    continue
                listed.add(name)
                rows.append((name, cmd.get_short_help_str(limit=80)))
            if rows:
                with formatter.section(section):
                    formatter.write_dl(rows)

        leftover = [n for n in commands if n not in listed]
        if leftover:
            rows = [(n, commands[n].get_short_help_str(limit=80)) for n in leftover]
            with formatter.section("Other"):
                formatter.write_dl(rows)


@click.group(cls=GroupedCli)
@click.version_option(package_name="winbox")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """winbox — Windows vulnerability-research platform for Kali."""
    ctx.ensure_object(dict)
    ctx.obj["cfg"] = Config.load()


# ─── Register subcommands (auto-discovered) ──────────────────────────────────
#
# Each cli/<module>.py exports REGISTER = (section_name, [click_cmd, ...]).
# We import every module in this package and pull its REGISTER tuple. Adding
# a new command becomes one edit (drop the file in cli/) instead of four
# (import + add_command + SECTIONS + conftest._CLI_MODULES).

import importlib  # noqa: E402
import pkgutil  # noqa: E402


def _discover_and_register() -> None:
    sections: dict[str, list[str]] = {}
    import warnings as _warnings

    package_path = __path__  # type: ignore[name-defined]
    for finder, mod_name, ispkg in pkgutil.iter_modules(package_path):
        if mod_name.startswith("_"):
            continue
        module = importlib.import_module(f"{__name__}.{mod_name}")
        register = getattr(module, "REGISTER", None)
        if register is None:
            # If a CLI module defines a click.command/click.group but no
            # REGISTER, the discovery would silently drop it -- the
            # contributor would only notice when their command failed
            # to appear in `winbox --help`. Warn instead.
            has_click_command = any(
                isinstance(getattr(module, name, None), click.BaseCommand)
                for name in dir(module)
                if not name.startswith("_")
            )
            if has_click_command:
                _warnings.warn(
                    f"winbox.cli.{mod_name}: defines click commands but no "
                    "REGISTER tuple — commands will not appear in `--help` "
                    "or be wired to the CLI. Add `REGISTER = (section, [cmd, ...])`.",
                    RuntimeWarning,
                    stacklevel=2,
                )
            continue
        section, commands = register
        for cmd in commands:
            cli.add_command(cmd)
            sections.setdefault(section, []).append(cmd.name)

    # Re-build GroupedCli.SECTIONS in the canonical display order so the
    # `--help` output groups stay stable regardless of file-system traversal
    # order.
    section_order = [
        "VM Lifecycle",
        "Execute",
        "Files",
        "Network",
        "Active Directory",
        "Target",
        "Malware Analysis",
        "Integrations",
    ]
    GroupedCli.SECTIONS = [(s, sections[s]) for s in section_order if s in sections] + [
        (s, sections[s]) for s in sections if s not in section_order
    ]


_discover_and_register()
