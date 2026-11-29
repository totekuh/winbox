"""Tunnel MCP tools — route host traffic through the Windows VM.

Supports two modes:
- **kvm** (default): IP forwarding on the Windows guest + host kernel routes.
- **ligolo**: Ligolo-ng userland tunnel with TUN interface.
"""

from __future__ import annotations

import json as _json
import time

from winbox.mcp import mcp
from winbox.mcp._common import GuestAgentError, _ensure_vm_ready, _get_state
from winbox.tunnel import AGENT_VM_PATH, TUN_INTERFACE


@mcp.tool()
def tunnel_up(mode: str = "kvm", interface: str = TUN_INTERFACE) -> str:
    """Bring the tunnel up — enable infrastructure only, no routes.

    Two modes are available:
    - **kvm** (default): Enables Windows IP forwarding. No extra software.
    - **ligolo**: Launches ligolo-proxy + agent + TUN interface.

    Add routes afterwards with ``tunnel_route(add="10.0.0.0/8")``.

    Args:
        mode: Tunnel mode — "kvm" or "ligolo".
        interface: TUN interface name on the host (ligolo mode only, default "ligolo").
    """
    from winbox.tunnel import save_active_mode

    if mode == "kvm":
        result = _up_kvm()
    else:
        result = _up_ligolo(interface)

    if not result.startswith("error"):
        cfg, _, _ = _get_state()
        save_active_mode(cfg, mode)
    return result


def _up_kvm() -> str:
    from winbox.tunnel import kvm

    cfg, vm, ga = _ensure_vm_ready()
    vm_ip = vm.ip()
    if not vm_ip:
        return "error: cannot detect VM IP"

    try:
        kvm.enable_routing(ga)
    except kvm.KvmRoutingError as e:
        return f"error: enable routing: {e}"

    return _json.dumps(
        {
            "status": "tunnel_up",
            "mode": "kvm",
            "vm_ip": vm_ip,
        }
    )


def _up_ligolo(interface: str) -> str:
    from winbox.tunnel import api, proxy

    cfg, vm, ga = _ensure_vm_ready()

    try:
        proxy.find_proxy()
    except proxy.ProxyNotFound as e:
        return str(e)

    try:
        pid = proxy.start(cfg)
    except proxy.ProxyError as e:
        return f"error: proxy failed to start: {e}"

    try:
        token = api.auth(cfg)
    except api.ApiError as e:
        return f"error: API auth failed: {e}"

    try:
        check = ga.exec(f'if exist "{AGENT_VM_PATH}" (echo OK) else (echo MISSING)', timeout=10)
        if "MISSING" in check.stdout:
            import shutil
            from pathlib import Path

            from winbox.setup.installer.downloads import LIGOLO_AGENT_EXE
            from winbox.tunnel import tunnel_dir

            cached = cfg.iso_dir / LIGOLO_AGENT_EXE
            if not cached.exists():
                return (
                    f"error: ligolo-agent.exe not on VM and not cached at {cached}. "
                    "Run 'winbox setup' or download it manually."
                )
            shared_dest = cfg.shared_dir / LIGOLO_AGENT_EXE
            cfg.shared_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached, shared_dest)
            ga.exec(
                f"copy Z:\\{LIGOLO_AGENT_EXE} {AGENT_VM_PATH}",
                timeout=30,
            )
    except GuestAgentError as e:
        return f"error: checking/uploading agent: {e}"

    try:
        ga.exec(f"taskkill /im ligolo-agent.exe /f 2>nul", timeout=10)
    except GuestAgentError:
        pass
    time.sleep(0.5)

    try:
        ga.exec_argv_detached(
            AGENT_VM_PATH,
            ["-connect", f"{cfg.host_ip}:{cfg.tunnel_proxy_port}", "-ignore-cert", "-retry"],
        )
    except GuestAgentError as e:
        return f"error: failed to start agent on VM: {e}"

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
        return (
            "error: agent did not connect within 30s. Check VM firewall/connectivity and proxy log."
        )

    try:
        api.create_interface(cfg, token, interface)
    except api.ApiError as e:
        err = str(e).lower()
        if "already" not in err and "busy" not in err:
            return f"error: create interface: {e}"

    try:
        api.start_tunnel(cfg, token, agent_id, interface)
    except api.ApiError as e:
        return f"error: start tunnel: {e}"

    return _json.dumps(
        {
            "status": "tunnel_up",
            "mode": "ligolo",
            "proxy_pid": pid,
            "agent_id": agent_id,
            "interface": interface,
        }
    )


@mcp.tool()
def tunnel_down(mode: str | None = None) -> str:
    """Stop the tunnel — remove routes and clean up.

    Mode is auto-detected from the active tunnel state. Pass mode
    explicitly only to override.

    Args:
        mode: Tunnel mode to tear down — "kvm" or "ligolo" (auto-detected if omitted).
    """
    from winbox.tunnel import clear_active_mode, load_active_mode

    cfg, _, _ = _get_state()
    if mode is None:
        mode = load_active_mode(cfg) or cfg.tunnel_mode

    if mode == "kvm":
        result = _down_kvm()
    else:
        result = _down_ligolo()

    clear_active_mode(cfg)
    return result


def _down_kvm() -> str:
    from winbox.tunnel import kvm
    from winbox.vm import VM, VMState

    cfg, vm, ga = _get_state()
    results = []
    vm_ip = vm.ip()

    if vm_ip:
        routes = kvm.list_host_routes(vm_ip)
        for subnet in routes:
            try:
                kvm.remove_host_route(subnet)
                results.append(f"route {subnet} removed")
            except kvm.KvmRoutingError as e:
                results.append(f"route {subnet}: {e}")
    else:
        results.append("VM IP not detected — skipped route cleanup")

    if vm.state() == VMState.RUNNING:
        try:
            kvm.disable_routing(ga)
            results.append("IP forwarding disabled")
        except kvm.KvmRoutingError as e:
            results.append(f"disable routing: {e}")
    else:
        results.append("VM not running — skipped routing disable")

    return _json.dumps({"status": "tunnel_down", "mode": "kvm", "details": results})


def _down_ligolo() -> str:
    from winbox.tunnel import api, proxy

    cfg, vm, ga = _get_state()
    results = []

    try:
        if proxy.is_running(cfg):
            token = api.auth(cfg)
            agent_list = api.agents(cfg, token)
            for agent in agent_list:
                aid = agent.get("id") or agent.get("ID")
                if aid is not None and agent.get("Running"):
                    try:
                        api.stop_tunnel(cfg, token, aid)
                        results.append(f"tunnel {aid} stopped")
                    except api.ApiError:
                        pass
    except Exception:
        pass

    try:
        ga.exec("taskkill /im ligolo-agent.exe /f 2>nul", timeout=10)
        results.append("agent killed")
    except GuestAgentError:
        results.append("agent not running or VM unreachable")

    if proxy.is_running(cfg):
        try:
            token = api.auth(cfg)
            api.delete_interface(cfg, token, TUN_INTERFACE)
        except Exception:
            pass

    stopped = proxy.stop(cfg)
    if stopped:
        results.append("proxy stopped")
    else:
        results.append("proxy was not running")

    return _json.dumps({"status": "tunnel_down", "mode": "ligolo", "details": results})


@mcp.tool()
def tunnel_route(
    add: str | None = None, remove: str | None = None, interface: str = TUN_INTERFACE
) -> str:
    """Add or remove a subnet route on a running tunnel.

    Mode is auto-detected from the active tunnel state.

    Args:
        add: Subnet to add, e.g. "172.16.0.0/12".
        remove: Subnet to remove, e.g. "172.16.0.0/12".
        interface: TUN interface name (ligolo mode only, default "ligolo").
    """
    from winbox.tunnel import load_active_mode

    if not add and not remove:
        return "error: specify add or remove (or both)"

    cfg, _, _ = _get_state()
    mode = load_active_mode(cfg) or cfg.tunnel_mode

    if mode == "kvm":
        return _route_kvm(add, remove)
    return _route_ligolo(add, remove, interface)


def _route_kvm(add: str | None, remove: str | None) -> str:
    from winbox.tunnel import kvm
    from winbox.vm import VM

    cfg, vm, ga = _get_state()
    vm_ip = vm.ip()
    if not vm_ip:
        return "error: cannot detect VM IP"

    results = []
    if add:
        try:
            kvm.add_host_route(add, vm_ip)
            results.append(f"added {add} via {vm_ip}")
        except kvm.KvmRoutingError as e:
            results.append(f"add {add} failed: {e}")

    if remove:
        try:
            kvm.remove_host_route(remove)
            results.append(f"removed {remove}")
        except kvm.KvmRoutingError as e:
            results.append(f"remove {remove} failed: {e}")

    return _json.dumps({"status": "ok", "mode": "kvm", "results": results})


def _route_ligolo(add: str | None, remove: str | None, interface: str) -> str:
    from winbox.tunnel import api, proxy

    cfg, vm, ga = _get_state()
    if not proxy.is_running(cfg):
        return "error: proxy not running — start tunnel first"

    try:
        token = api.auth(cfg)
    except api.ApiError as e:
        return f"error: API auth: {e}"

    results = []
    if add:
        try:
            api.add_routes(cfg, token, interface, [add])
            results.append(f"added {add}")
        except api.ApiError as e:
            results.append(f"add {add} failed: {e}")

    if remove:
        try:
            api.delete_route(cfg, token, interface, remove)
            results.append(f"removed {remove}")
        except api.ApiError as e:
            results.append(f"remove {remove} failed: {e}")

    return _json.dumps({"status": "ok", "mode": "ligolo", "results": results})


@mcp.tool()
def tunnel_routes(interface: str = TUN_INTERFACE) -> str:
    """List active routes on the tunnel.

    Mode is auto-detected from the active tunnel state.

    Args:
        interface: TUN interface name (ligolo mode only, default "ligolo").
    """
    from winbox.tunnel import load_active_mode

    cfg, _, _ = _get_state()
    mode = load_active_mode(cfg) or cfg.tunnel_mode

    if mode == "kvm":
        return _routes_kvm()
    return _routes_ligolo(interface)


def _routes_kvm() -> str:
    from winbox.tunnel import kvm
    from winbox.vm import VM

    cfg, vm, ga = _get_state()
    vm_ip = vm.ip()
    if not vm_ip:
        return _json.dumps({"mode": "kvm", "routes": [], "error": "VM IP not detected"})

    routes = kvm.list_host_routes(vm_ip)
    return _json.dumps(
        {
            "mode": "kvm",
            "vm_ip": vm_ip,
            "routes": [{"destination": r, "via": vm_ip} for r in routes],
        }
    )


def _routes_ligolo(interface: str) -> str:
    from winbox.tunnel import api, proxy

    cfg, vm, ga = _get_state()
    if not proxy.is_running(cfg):
        return "error: proxy not running — start tunnel first"

    try:
        token = api.auth(cfg)
    except api.ApiError as e:
        return f"error: API auth: {e}"

    interfaces = api.list_interfaces(cfg, token)
    iface = interfaces.get(interface)
    if not iface:
        return _json.dumps(
            {"mode": "ligolo", "interface": interface, "routes": [], "error": "interface not found"}
        )

    routes = iface.get("Routes", [])
    return _json.dumps({"mode": "ligolo", "interface": interface, "routes": routes})


@mcp.tool()
def tunnel_listener(
    add_addr: str | None = None,
    add_redirect: str | None = None,
    remove_id: int | None = None,
    network: str = "tcp",
) -> str:
    """Add or remove a reverse listener on a running tunnel (ligolo mode only).

    Listeners accept connections on the agent (VM) side and forward them
    through the tunnel back to the proxy (host). Use for NTLM relay,
    responder capture, or any service that must bind on the VM's IP.

    Args:
        add_addr: Bind address on the agent, e.g. "0.0.0.0:445".
        add_redirect: Forward target on the host, e.g. "127.0.0.1:445".
        remove_id: ListenerID to remove (from tunnel_listeners output).
        network: Network type (default "tcp").
    """
    from winbox.tunnel import api, proxy

    if not add_addr and add_redirect is None and remove_id is None:
        return "error: specify add_addr+add_redirect to create, or remove_id to delete"

    if add_addr and not add_redirect:
        return "error: add_redirect required when add_addr specified"

    cfg, vm, ga = _get_state()
    if not proxy.is_running(cfg):
        return "error: proxy not running — listeners require ligolo mode"

    try:
        token = api.auth(cfg)
    except api.ApiError as e:
        return f"error: API auth: {e}"

    agent_id = api.first_agent_id(cfg, token)
    if agent_id is None:
        return "error: no agent connected"

    results = []
    if add_addr and add_redirect:
        try:
            _, port_s = add_addr.rsplit(":", 1)
            port = int(port_s)
            check = ga.exec("netstat -ano", timeout=10)
            for line in check.stdout.splitlines():
                if "LISTENING" not in line:
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[1].endswith(f":{port}"):
                    return f"error: port {port} already in use on VM (PID {parts[-1]})"
        except (ValueError, IndexError):
            return f"error: invalid agent address: {add_addr}"
        except GuestAgentError:
            pass
        try:
            api.create_listener(cfg, token, agent_id, add_addr, add_redirect, network)
            results.append(f"created {add_addr} -> {add_redirect}")
        except api.ApiError as e:
            results.append(f"create failed: {e}")

    if remove_id is not None:
        try:
            api.delete_listener(cfg, token, remove_id, agent_id)
            results.append(f"removed listener {remove_id}")
        except api.ApiError as e:
            results.append(f"remove {remove_id} failed: {e}")

    return _json.dumps({"status": "ok", "results": results})


@mcp.tool()
def tunnel_listeners() -> str:
    """List active reverse listeners on the tunnel (ligolo mode only)."""
    from winbox.tunnel import api, proxy

    cfg, vm, ga = _get_state()
    if not proxy.is_running(cfg):
        return "error: proxy not running — listeners require ligolo mode"

    try:
        token = api.auth(cfg)
    except api.ApiError as e:
        return f"error: API auth: {e}"

    listeners = api.list_listeners(cfg, token)
    return _json.dumps({"listeners": listeners})


@mcp.tool()
def tunnel_status() -> str:
    """Report tunnel state — detects both KVM and ligolo modes."""
    from winbox.tunnel import api, kvm, proxy
    from winbox.vm import VMState

    cfg, vm, ga = _get_state()

    status: dict = {
        "default_mode": cfg.tunnel_mode,
        "kvm": {"routes": [], "ip_forward": None, "vm_ip": None},
        "ligolo": {
            "proxy_running": False,
            "proxy_pid": None,
            "agents": [],
            "interfaces": {},
            "tunnel_active": False,
        },
    }

    # KVM status
    vm_ip = vm.ip()
    if vm_ip:
        status["kvm"]["vm_ip"] = vm_ip
        status["kvm"]["routes"] = kvm.list_host_routes(vm_ip)
        if vm.state() == VMState.RUNNING:
            try:
                info = kvm.check_routing(ga)
                status["kvm"]["ip_forward"] = info["ip_forward"]
                status["kvm"]["rras_status"] = info["rras_status"]
            except kvm.KvmRoutingError:
                status["kvm"]["error"] = "cannot query VM routing state"

    # Ligolo status
    pid = proxy.is_running(cfg)
    status["ligolo"]["proxy_running"] = pid is not None
    status["ligolo"]["proxy_pid"] = pid

    if pid:
        try:
            token = api.auth(cfg)
            status["ligolo"]["agents"] = api.agents(cfg, token)
            status["ligolo"]["interfaces"] = api.list_interfaces(cfg, token)
            status["ligolo"]["tunnel_active"] = any(
                a.get("Running") for a in status["ligolo"]["agents"]
            )
        except api.ApiError:
            status["ligolo"]["api_error"] = "could not reach API"

    return _json.dumps(status)
