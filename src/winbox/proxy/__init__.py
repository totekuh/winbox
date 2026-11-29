"""Chisel SOCKS5 proxy — route traffic through the VM's network stack."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from winbox.config import Config

CHISEL_VM_PATH = r"C:\Tools\chisel.exe"
DEFAULT_PORT = 8443
DEFAULT_SOCKS_PORT = 1080


def proxy_dir(cfg: Config) -> Path:
    return cfg.winbox_dir / "proxy"


def server_pidfile(cfg: Config) -> Path:
    return proxy_dir(cfg) / "chisel-server.pid"
