"""Tunnel commands — route Linux traffic through the Windows VM.

Supports two modes (--mode / TUNNEL_MODE config):
  kvm    — IP forwarding on the Windows guest + host kernel routes (default)
  ligolo — ligolo-ng userland tunnel with TUN interface
"""

from __future__ import annotations

import json
import time

import click

from winbox.cli import console
from winbox.config import TUNNEL_MODES, Config
from winbox.vm import VM, GuestAgent, GuestAgentError, VMState


def _resolve_mode(ctx: click.Context, mode: str | None) -> str:
    """Resolve tunnel mode: explicit flag > active state file > config default."""
    from winbox.tunnel import load_active_mode

    cfg: Config = ctx.obj["cfg"]
    if mode:
        return mode
    active = load_active_mode(cfg)
    if active:
        return active
    return cfg.tunnel_mode


@click.group("tunnel")
def tunnel() -> None:
    """Route host traffic through the VM's VPN (kvm or ligolo mode)."""
    pass


# ─── up ─────────────────────────────────────────────────────────────────────


@tunnel.command("up")
@click.option(
    "--mode",
    "-m",
    type=click.Choice(TUNNEL_MODES),
    default=None,
    help="Tunnel mode (default: from config, usually kvm).",
)
@click.option("--interface", "-i", default="ligolo", help="TUN interface name (ligolo mode).")
@click.pass_context
def tunnel_up(ctx: click.Context, mode: str | None, interface: str) -> None:
    """Bring the tunnel up — enable routing (kvm) or start proxy+agent (ligolo).

    Add routes afterwards with: winbox tunnel route add <subnet>
    """
    mode = _resolve_mode(ctx, mode)
    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)
    ga = GuestAgent(cfg)

    if vm.state() != VMState.RUNNING:
        console.print(f"[red][-][/] VM not running (state: {vm.state().value})")
        raise SystemExit(1)

    from winbox.tunnel import save_active_mode

    if mode == "kvm":
        _up_kvm(cfg, vm, ga)
    else:
        _up_ligolo(cfg, ga, interface)

    save_active_mode(cfg, mode)


def _up_kvm(cfg: Config, vm: VM, ga: GuestAgent) -> None:
    from winbox.tunnel import kvm

    vm_ip = vm.ip()
    if not vm_ip:
        console.print("[red][-][/] Cannot detect VM IP")
        raise SystemExit(1)

    console.print("[blue][*][/] Enabling IP forwarding on VM...")
    try:
        kvm.enable_routing(ga)
    except kvm.KvmRoutingError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    console.print(f"[green][+][/] KVM tunnel up (VM {vm_ip})")
    console.print("[dim]Add routes: winbox tunnel route add <subnet>[/]")


def _up_ligolo(cfg: Config, ga: GuestAgent, interface: str) -> None:
    from winbox.tunnel import AGENT_VM_PATH, api, proxy

    try:
        proxy.find_proxy()
    except proxy.ProxyNotFound as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    console.print("[blue][*][/] Starting ligolo proxy...")
    try:
        pid = proxy.start(cfg)
    except proxy.ProxyError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    console.print(f"[green][+][/] Proxy running (PID {pid})")

    token = api.auth(cfg)

    try:
        check = ga.exec(
            f'if exist "{AGENT_VM_PATH}" (echo OK) else (echo MISSING)',
            timeout=10,
        )
        if "MISSING" in check.stdout:
            console.print("[blue][*][/] Uploading ligolo-agent.exe to VM...")
            import shutil

            from winbox.setup.installer.downloads import LIGOLO_AGENT_EXE

            cached = cfg.iso_dir / LIGOLO_AGENT_EXE
            if not cached.exists():
                console.print(
                    f"[red][-][/] {LIGOLO_AGENT_EXE} not cached. Run winbox setup or download it."
                )
                raise SystemExit(1)
            shared_dest = cfg.shared_dir / LIGOLO_AGENT_EXE
            cfg.shared_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached, shared_dest)
            ga.exec(f"copy Z:\\{LIGOLO_AGENT_EXE} {AGENT_VM_PATH}", timeout=30)
            console.print("[green][+][/] Agent uploaded")
    except GuestAgentError as e:
        console.print(f"[red][-][/] Agent check/upload failed: {e}")
        raise SystemExit(1)

    try:
        ga.exec("taskkill /im ligolo-agent.exe /f 2>nul", timeout=10)
    except GuestAgentError:
        pass
    time.sleep(0.5)

    console.print("[blue][*][/] Starting agent on VM...")
    try:
        ga.exec_argv_detached(
            AGENT_VM_PATH,
            ["-connect", f"{cfg.host_ip}:{cfg.tunnel_proxy_port}", "-ignore-cert", "-retry"],
        )
    except GuestAgentError as e:
        console.print(f"[red][-][/] Failed to start agent: {e}")
        raise SystemExit(1)

    console.print("[blue][*][/] Waiting for agent to connect...")
    agent_id = None
    for _ in range(30):
        time.sleep(1)
        try:
            agent_list = api.agents(cfg, token)
            if agent_list:
                agent_id = agent_list[0].get("id") or agent_list[0].get("ID")
                break
        except api.ApiError:
            pass

    if agent_id is None:
        console.print("[red][-][/] Agent did not connect within 30s")
        raise SystemExit(1)
    console.print(f"[green][+][/] Agent connected (ID {agent_id})")

    try:
        api.create_interface(cfg, token, interface)
    except api.ApiError as e:
        err = str(e).lower()
        if "already" not in err and "busy" not in err:
            console.print(f"[red][-][/] Create interface: {e}")
            raise SystemExit(1)

    api.start_tunnel(cfg, token, agent_id, interface)
    console.print(f"[green][+][/] Ligolo tunnel up on {interface}")
    console.print("[dim]Add routes: winbox tunnel route add <subnet>[/]")


# ─── down ───────────────────────────────────────────────────────────────────


@tunnel.command("down")
@click.option(
    "--mode",
    "-m",
    type=click.Choice(TUNNEL_MODES),
    default=None,
    help="Tunnel mode (default: from config).",
)
@click.pass_context
def tunnel_down(ctx: click.Context, mode: str | None) -> None:
    """Stop the tunnel and clean up."""
    mode = _resolve_mode(ctx, mode)
    cfg: Config = ctx.obj["cfg"]

    from winbox.tunnel import clear_active_mode

    if mode == "kvm":
        _down_kvm(cfg)
    else:
        _down_ligolo(cfg)

    clear_active_mode(cfg)


def _down_kvm(cfg: Config) -> None:
    from winbox.tunnel import kvm

    vm = VM(cfg)
    ga = GuestAgent(cfg)
    vm_ip = vm.ip()

    if vm_ip:
        routes = kvm.list_host_routes(vm_ip)
        for subnet in routes:
            try:
                kvm.remove_host_route(subnet)
                console.print(f"[green][+][/] Route removed: {subnet}")
            except kvm.KvmRoutingError as e:
                console.print(f"[yellow][!][/] {e}")
    else:
        console.print("[yellow][!][/] Cannot detect VM IP — skipping route cleanup")

    if vm.state() == VMState.RUNNING:
        try:
            kvm.disable_routing(ga)
            console.print("[green][+][/] IP forwarding disabled")
        except kvm.KvmRoutingError as e:
            console.print(f"[yellow][!][/] {e}")
    else:
        console.print("[dim]VM not running — skipping routing disable[/]")


def _down_ligolo(cfg: Config) -> None:
    from winbox.tunnel import TUN_INTERFACE, api, proxy

    ga = GuestAgent(cfg)

    if proxy.is_running(cfg):
        try:
            token = api.auth(cfg)
            for agent in api.agents(cfg, token):
                aid = agent.get("id") or agent.get("ID")
                if aid is not None and agent.get("Running"):
                    api.stop_tunnel(cfg, token, aid)
                    console.print(f"[green][+][/] Tunnel {aid} stopped")
        except Exception:
            pass

    try:
        ga.exec("taskkill /im ligolo-agent.exe /f 2>nul", timeout=10)
        console.print("[green][+][/] Agent killed")
    except GuestAgentError:
        pass

    if proxy.is_running(cfg):
        try:
            token = api.auth(cfg)
            api.delete_interface(cfg, token, TUN_INTERFACE)
        except Exception:
            pass

    if proxy.stop(cfg):
        console.print("[green][+][/] Proxy stopped")
    else:
        console.print("[dim]Proxy was not running[/]")


# ─── status ─────────────────────────────────────────────────────────────────


@tunnel.command("status")
@click.pass_context
def tunnel_status(ctx: click.Context) -> None:
    """Show tunnel state (auto-detects active mode)."""
    from winbox.tunnel import api, kvm, proxy

    cfg: Config = ctx.obj["cfg"]
    vm = VM(cfg)

    console.print(f"[blue][*][/] Default mode: {cfg.tunnel_mode}")

    # KVM status
    vm_ip = vm.ip()
    if vm_ip:
        routes = kvm.list_host_routes(vm_ip)
        if routes:
            console.print(f"[green][+][/] KVM routes via {vm_ip}:")
            for r in routes:
                console.print(f"  {r}")

        if vm.state() == VMState.RUNNING:
            ga = GuestAgent(cfg)
            try:
                info = kvm.check_routing(ga)
                fwd = "[green]enabled[/]" if info["ip_forward"] else "[red]disabled[/]"
                console.print(f"  IP forwarding: {fwd}")
                console.print(f"  RRAS: {info['rras_status']}")
            except kvm.KvmRoutingError:
                console.print("  [yellow][!][/] Cannot query VM routing state")
    else:
        console.print("[dim]VM IP not detected — KVM status unavailable[/]")

    # Ligolo status
    pid = proxy.is_running(cfg)
    if pid:
        console.print(f"[green][+][/] Ligolo proxy running (PID {pid})")
        try:
            token = api.auth(cfg)
            agents = api.agents(cfg, token)
            interfaces = api.list_interfaces(cfg, token)
            for agent in agents:
                name = agent.get("Name", "?")
                alive = agent.get("SessionID", "") != ""
                running = agent.get("Running", False)
                status = (
                    "[green]active[/]"
                    if running
                    else ("[yellow]connected[/]" if alive else "[red]offline[/]")
                )
                console.print(f"  Agent: {name} — {status}")
            if interfaces:
                console.print(f"  Interfaces: {json.dumps(interfaces, indent=2)}")
        except api.ApiError as e:
            console.print(f"[yellow][!][/] API error: {e}")
    else:
        console.print("[dim]Ligolo proxy not running[/]")

    console.print(f"[green][+][/] Proxy running (PID {pid})")
    try:
        token = api.auth(cfg)
        agents = api.agents(cfg, token)
        interfaces = api.list_interfaces(cfg, token)
        for agent in agents:
            name = agent.get("Name", "?")
            alive = agent.get("SessionID", "") != ""
            running = agent.get("Running", False)
            status = (
                "[green]active[/]"
                if running
                else ("[yellow]connected[/]" if alive else "[red]offline[/]")
            )
            console.print(f"  Agent: {name} — {status}")
        if interfaces:
            console.print(f"  Interfaces: {json.dumps(interfaces, indent=2)}")
    except api.ApiError as e:
        console.print(f"[yellow][!][/] API error: {e}")


# ─── route ──────────────────────────────────────────────────────────────────


@tunnel.group("route")
def tunnel_route() -> None:
    """Manage routes on a running tunnel."""
    pass


def _parse_subnets(subnet: str | None, file: str | None) -> list[str]:
    """Collect subnets from argument and/or file, validate CIDR format."""
    import ipaddress

    subnets = []
    if subnet:
        subnets.append(subnet)
    if file:
        from pathlib import Path

        path = Path(file)
        if not path.exists():
            raise click.BadParameter(f"file not found: {file}")
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            subnets.append(line)
    if not subnets:
        raise click.UsageError("specify a SUBNET argument or --file")
    for s in subnets:
        try:
            ipaddress.ip_network(s, strict=False)
        except ValueError as e:
            raise click.BadParameter(f"invalid CIDR: {s} ({e})")
    return subnets


@tunnel_route.command("add")
@click.argument("subnet", required=False, default=None)
@click.option("--file", "-f", "file", default=None, help="File with one subnet per line.")
@click.option("--interface", "-i", default="ligolo")
@click.pass_context
def route_add(ctx: click.Context, subnet: str | None, file: str | None, interface: str) -> None:
    """Add subnet route(s). Pass a SUBNET and/or --file with one per line."""
    try:
        subnets = _parse_subnets(subnet, file)
    except (click.BadParameter, click.UsageError) as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    mode = _resolve_mode(ctx, None)
    cfg: Config = ctx.obj["cfg"]
    failed = 0

    for s in subnets:
        if mode == "kvm":
            _route_add_kvm(cfg, s)
        else:
            _route_add_ligolo(cfg, s, interface)

    console.print(f"[green][+][/] {len(subnets)} route(s) added")


def _route_add_kvm(cfg: Config, subnet: str) -> None:
    from winbox.tunnel import kvm

    vm = VM(cfg)
    vm_ip = vm.ip()
    if not vm_ip:
        console.print("[red][-][/] Cannot detect VM IP")
        raise SystemExit(1)
    try:
        kvm.add_host_route(subnet, vm_ip)
        console.print(f"  {subnet} via {vm_ip}")
    except kvm.KvmRoutingError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)


def _route_add_ligolo(cfg: Config, subnet: str, interface: str) -> None:
    from winbox.tunnel import api, proxy

    if not proxy.is_running(cfg):
        console.print("[red][-][/] Proxy not running")
        raise SystemExit(1)
    token = api.auth(cfg)
    api.add_routes(cfg, token, interface, [subnet])
    console.print(f"  {subnet}")


@tunnel_route.command("rm")
@click.argument("subnet", required=False, default=None)
@click.option("--all", "remove_all", is_flag=True, help="Remove all routes.")
@click.option("--interface", "-i", default="ligolo")
@click.pass_context
def route_rm(ctx: click.Context, subnet: str | None, remove_all: bool, interface: str) -> None:
    """Remove a subnet route, or --all to remove all routes."""
    mode = _resolve_mode(ctx, None)
    cfg: Config = ctx.obj["cfg"]

    if not subnet and not remove_all:
        console.print("[red][-][/] Specify a SUBNET or --all")
        raise SystemExit(1)

    if mode == "kvm":
        from winbox.tunnel import kvm

        vm = VM(cfg)
        vm_ip = vm.ip()
        if not vm_ip:
            console.print("[red][-][/] Cannot detect VM IP")
            raise SystemExit(1)
        if remove_all:
            routes = kvm.list_host_routes(vm_ip)
            if not routes:
                console.print("[dim]No routes to remove[/]")
                return
            for r in routes:
                try:
                    kvm.remove_host_route(r)
                    console.print(f"  removed {r}")
                except kvm.KvmRoutingError as e:
                    console.print(f"[red][-][/] {e}")
            console.print(f"[green][+][/] {len(routes)} route(s) removed")
        else:
            try:
                kvm.remove_host_route(subnet)
                console.print(f"[green][+][/] Route removed: {subnet}")
            except kvm.KvmRoutingError as e:
                console.print(f"[red][-][/] {e}")
                raise SystemExit(1)
    else:
        from winbox.tunnel import api, proxy

        if not proxy.is_running(cfg):
            console.print("[red][-][/] Proxy not running")
            raise SystemExit(1)
        token = api.auth(cfg)
        if remove_all:
            interfaces = api.list_interfaces(cfg, token)
            iface = interfaces.get(interface)
            if not iface:
                console.print("[dim]No routes to remove[/]")
                return
            routes = iface.get("Routes", [])
            count = 0
            for r in routes:
                dest = r.get("Destination")
                if dest:
                    api.delete_route(cfg, token, interface, dest)
                    console.print(f"  removed {dest}")
                    count += 1
            console.print(f"[green][+][/] {count} route(s) removed")
        else:
            api.delete_route(cfg, token, interface, subnet)
            console.print(f"[green][+][/] Route removed: {subnet}")


@tunnel_route.command("ls")
@click.option("--interface", "-i", default="ligolo")
@click.pass_context
def route_ls(ctx: click.Context, interface: str) -> None:
    """List active routes."""
    mode = _resolve_mode(ctx, None)
    cfg: Config = ctx.obj["cfg"]

    if mode == "kvm":
        from winbox.tunnel import kvm

        vm = VM(cfg)
        vm_ip = vm.ip()
        if not vm_ip:
            console.print("[red][-][/] Cannot detect VM IP")
            raise SystemExit(1)
        routes = kvm.list_host_routes(vm_ip)
        if not routes:
            console.print("[dim]No KVM routes[/]")
            return
        for r in routes:
            console.print(f"  {r} via {vm_ip}")
    else:
        from winbox.tunnel import api, proxy

        if not proxy.is_running(cfg):
            console.print("[red][-][/] Proxy not running")
            raise SystemExit(1)
        token = api.auth(cfg)
        interfaces = api.list_interfaces(cfg, token)
        iface = interfaces.get(interface)
        if not iface:
            console.print(f"[yellow][!][/] Interface '{interface}' not found")
            return
        routes = iface.get("Routes", [])
        if not routes:
            console.print("[dim]No routes[/]")
            return
        for r in routes:
            dest = r.get("Destination", "?")
            active = "[green]active[/]" if r.get("Active") else "[dim]inactive[/]"
            console.print(f"  {dest}  {active}")


# ─── listener (ligolo only) ────────────────────────────────────────────────


@tunnel.group("listener")
def tunnel_listener() -> None:
    """Manage reverse listeners (ligolo mode only)."""
    pass


@tunnel_listener.command("add")
@click.argument("agent_addr")
@click.argument("redirect_addr")
@click.option("--network", "-n", default="tcp", help="Network type (default: tcp).")
@click.pass_context
def listener_add(ctx: click.Context, agent_addr: str, redirect_addr: str, network: str) -> None:
    """Create a listener — accept connections on the agent, forward to host.

    AGENT_ADDR is the bind address on the VM (e.g. 0.0.0.0:445).
    REDIRECT_ADDR is the forward target on the host (e.g. 127.0.0.1:445).
    """
    from winbox.tunnel import api, proxy

    cfg: Config = ctx.obj["cfg"]
    if not proxy.is_running(cfg):
        console.print("[red][-][/] Proxy not running (listeners require ligolo mode)")
        raise SystemExit(1)

    try:
        _, port_s = agent_addr.rsplit(":", 1)
        port = int(port_s)
    except (ValueError, IndexError):
        console.print(f"[red][-][/] Invalid agent address: {agent_addr}")
        raise SystemExit(1)

    ga = GuestAgent(cfg)
    try:
        result = ga.exec("netstat -ano", timeout=10)
        for line in result.stdout.splitlines():
            if "LISTENING" not in line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1].endswith(f":{port}"):
                console.print(f"[red][-][/] Port {port} already in use on VM (PID {parts[-1]})")
                raise SystemExit(1)
    except GuestAgentError:
        pass

    token = api.auth(cfg)
    agent_id = api.first_agent_id(cfg, token)
    if agent_id is None:
        console.print("[red][-][/] No agent connected")
        raise SystemExit(1)
    try:
        api.create_listener(cfg, token, agent_id, agent_addr, redirect_addr, network)
    except api.ApiError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    console.print(f"[green][+][/] Listener added: {agent_addr} -> {redirect_addr}")


@tunnel_listener.command("rm")
@click.argument("listener_id", type=int)
@click.pass_context
def listener_rm(ctx: click.Context, listener_id: int) -> None:
    """Remove a listener by its ID."""
    from winbox.tunnel import api, proxy

    cfg: Config = ctx.obj["cfg"]
    if not proxy.is_running(cfg):
        console.print("[red][-][/] Proxy not running")
        raise SystemExit(1)
    token = api.auth(cfg)
    agent_id = api.first_agent_id(cfg, token)
    if agent_id is None:
        console.print("[red][-][/] No agent connected")
        raise SystemExit(1)
    try:
        api.delete_listener(cfg, token, listener_id, agent_id)
    except api.ApiError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    console.print(f"[green][+][/] Listener {listener_id} removed")


@tunnel_listener.command("ls")
@click.pass_context
def listener_ls(ctx: click.Context) -> None:
    """List active listeners."""
    from winbox.tunnel import api, proxy

    cfg: Config = ctx.obj["cfg"]
    if not proxy.is_running(cfg):
        console.print("[red][-][/] Proxy not running")
        raise SystemExit(1)
    token = api.auth(cfg)
    listeners = api.list_listeners(cfg, token)
    if not listeners:
        console.print("[dim]No listeners[/]")
        return
    for ln in listeners:
        lid = ln.get("ListenerID", "?")
        addr = ln.get("ListenerAddr", "?")
        redir = ln.get("RedirectAddr", "?")
        online = "[green]online[/]" if ln.get("Online") else "[dim]offline[/]"
        console.print(f"  [{lid}] {addr} -> {redir}  {online}")


REGISTER = ("Tunnel", [tunnel])
