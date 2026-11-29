"""Tunnel integration — route Linux traffic through the Windows VM.

Supports two modes:
- **kvm**: IP forwarding on the Windows guest + host kernel routes (default).
- **ligolo**: Ligolo-ng userland tunnel with TUN interface.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from winbox.config import Config

API_USER = "ligolo"
API_PASS = "ligolo"
TUN_INTERFACE = "ligolo"
AGENT_VM_PATH = r"C:\Tools\ligolo-agent.exe"


def tunnel_dir(cfg: Config) -> Path:
    return cfg.winbox_dir / "tunnel"


def pidfile_path(cfg: Config) -> Path:
    return tunnel_dir(cfg) / "ligolo-proxy.pid"


def config_path(cfg: Config) -> Path:
    return tunnel_dir(cfg) / "ligolo-ng.yaml"


def _mode_file(cfg: Config) -> Path:
    return tunnel_dir(cfg) / "active-mode"


def save_active_mode(cfg: Config, mode: str) -> None:
    """Persist the active tunnel mode so route/down commands inherit it."""
    path = _mode_file(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(mode + "\n")


def load_active_mode(cfg: Config) -> str | None:
    """Read the active tunnel mode, or None if no tunnel is up."""
    path = _mode_file(cfg)
    if not path.exists():
        return None
    return path.read_text().strip() or None


def clear_active_mode(cfg: Config) -> None:
    """Remove the active mode file on tunnel down."""
    path = _mode_file(cfg)
    if path.exists():
        path.unlink()
