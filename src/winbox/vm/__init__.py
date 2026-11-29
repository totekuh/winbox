"""VM infrastructure — lifecycle, guest agent."""

from winbox.vm.guest import (
    ExecResult,
    GuestAgent,
    GuestAgentError,
    GuestAgentUnreachable,
    GuestExecAbandoned,
    GuestExecTimeout,
)
from winbox.vm.lifecycle import VM
from winbox.vm.virsh import VMState, virsh_run

__all__ = [
    "VM",
    "VMState",
    "virsh_run",
    "ExecResult",
    "GuestAgent",
    "GuestAgentError",
    "GuestAgentUnreachable",
    "GuestExecAbandoned",
    "GuestExecTimeout",
]
