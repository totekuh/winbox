"""Execution — command runner, interactive shell."""

from winbox.exec.executor import resolve_exe, run_command, run_command_bg
from winbox.exec.shell import open_shell

__all__ = ["run_command", "run_command_bg", "resolve_exe", "open_shell"]
