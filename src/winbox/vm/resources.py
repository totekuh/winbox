"""VM resource management — CPU and RAM via libvirt domain XML."""

from __future__ import annotations

import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING

from winbox.vm.virsh import VMState, virsh_run

if TYPE_CHECKING:
    from winbox.config import Config


class ResourceError(RuntimeError):
    pass


def _inactive_domain(cfg: Config) -> ET.Element:
    result = virsh_run("dumpxml", cfg.vm_name, "--inactive", check=False)
    if result.returncode != 0:
        msg = result.stderr.strip() or result.stdout.strip() or result.returncode
        raise ResourceError(f"cannot read domain XML: {msg}")
    try:
        return ET.fromstring(result.stdout)
    except ET.ParseError as exc:
        raise ResourceError(f"domain XML is invalid: {exc}") from exc


def _define_domain(cfg: Config, domain: ET.Element) -> None:
    domain_xml = ET.tostring(domain, encoding="unicode")
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".xml",
            delete=False,
            encoding="utf-8",
        ) as handle:
            handle.write(domain_xml)
            temporary = handle.name
        result = virsh_run("define", temporary, check=False)
        if result.returncode != 0:
            msg = result.stderr.strip() or result.stdout.strip() or result.returncode
            raise ResourceError(f"virsh define failed: {msg}")
    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink()
            except OSError:
                pass


def get_resources(cfg: Config) -> dict:
    """Read current CPU/RAM from the inactive domain XML."""
    domain = _inactive_domain(cfg)

    mem_el = domain.find("memory")
    ram_kb = int(mem_el.text) if mem_el is not None and mem_el.text else 0
    unit = (mem_el.get("unit", "KiB") if mem_el is not None else "KiB").lower()
    if unit == "gib":
        ram_mb = ram_kb * 1024
    elif unit in ("mib", "mb"):
        ram_mb = ram_kb
    else:
        ram_mb = ram_kb // 1024

    vcpu_el = domain.find("vcpu")
    cpus = int(vcpu_el.text) if vcpu_el is not None and vcpu_el.text else 0

    topo = {"sockets": 1, "cores": cpus, "threads": 1}
    cpu_el = domain.find("cpu")
    if cpu_el is not None:
        topo_el = cpu_el.find("topology")
        if topo_el is not None:
            topo["sockets"] = int(topo_el.get("sockets", 1))
            topo["cores"] = int(topo_el.get("cores", 1))
            topo["threads"] = int(topo_el.get("threads", 1))

    return {
        "ram_mb": ram_mb,
        "cpus": cpus,
        "sockets": topo["sockets"],
        "cores": topo["cores"],
        "threads": topo["threads"],
    }


def set_resources(
    cfg: Config,
    cpus: int | None = None,
    ram_mb: int | None = None,
) -> dict:
    """Set CPU/RAM on the domain XML and persist to winbox config.

    VM must be shut off. Uses 1-socket topology (sockets=1, cores=N)
    to avoid Windows socket caps.
    """
    from winbox.vm.lifecycle import VM

    vm = VM(cfg)
    if vm.state() not in (VMState.SHUTOFF, VMState.NOT_FOUND):
        raise ResourceError(f"VM must be shut off to change resources (state: {vm.state().value})")

    if cpus is None and ram_mb is None:
        raise ResourceError("specify cpus or ram_mb (or both)")

    if cpus is not None and cpus <= 0:
        raise ResourceError(f"cpus must be > 0 (got {cpus})")
    if ram_mb is not None and ram_mb <= 0:
        raise ResourceError(f"ram_mb must be > 0 (got {ram_mb})")

    domain = _inactive_domain(cfg)

    if ram_mb is not None:
        ram_kb = ram_mb * 1024
        for tag in ("memory", "currentMemory"):
            el = domain.find(tag)
            if el is not None:
                el.text = str(ram_kb)
                el.set("unit", "KiB")
        cfg.persist("VM_RAM", str(ram_mb))

    if cpus is not None:
        vcpu_el = domain.find("vcpu")
        if vcpu_el is not None:
            vcpu_el.text = str(cpus)

        cpu_el = domain.find("cpu")
        if cpu_el is None:
            cpu_el = ET.SubElement(
                domain,
                "cpu",
                {
                    "mode": "host-passthrough",
                    "check": "none",
                },
            )
        topo_el = cpu_el.find("topology")
        if topo_el is None:
            topo_el = ET.SubElement(cpu_el, "topology")
        topo_el.set("sockets", "1")
        topo_el.set("dies", "1")
        topo_el.set("clusters", "1")
        topo_el.set("cores", str(cpus))
        topo_el.set("threads", "1")
        cfg.persist("VM_CPUS", str(cpus))

    _define_domain(cfg, domain)
    return get_resources(cfg)
