"""Coverage manifest for the live end-to-end suite.

Every CLI command and every MCP tool must appear here exactly once, with a
status saying how it is covered. ``tests/test_e2e_coverage.py`` enforces that
against the real click tree and the real MCP registry, so adding a command or
tool fails the build until someone decides how it gets exercised.

The point is that "we test everything" stays a checkable claim rather than an
aspiration that quietly rots. Anything genuinely untestable in CI is
``EXCLUDED`` with a reason you can read and argue with — not silently absent.

Statuses
--------
``LIVE``      Exercised against a running VM by ``tests/test_e2e_live.py``.
``GROUP``     A click group node, not an invocable command. Its ``--help`` is
              still checked by the CLI walk test.
``EXCLUDED``  Deliberately not run live. The note says why.
"""

from __future__ import annotations

LIVE = "LIVE"
GROUP = "GROUP"
EXCLUDED = "EXCLUDED"


# ─── CLI commands ───────────────────────────────────────────────────────────

CLI_COVERAGE: dict[str, tuple[str, str]] = {
    # Groups — no behavior of their own beyond dispatch.
    "applocker": (GROUP, ""),
    "autologin": (GROUP, ""),
    "av": (GROUP, ""),
    "binfmt": (GROUP, ""),
    "capture": (GROUP, ""),
    "detonate": (GROUP, ""),
    "dns": (GROUP, ""),
    "domain": (GROUP, ""),
    "hosts": (GROUP, ""),
    "iso": (GROUP, ""),
    "kdbg ghidra": (GROUP, ""),
    "jobs": (GROUP, ""),
    "kdbg": (GROUP, ""),
    "net": (GROUP, ""),
    "sinkhole": (GROUP, ""),
    "perf": (GROUP, ""),
    "proxy": (GROUP, ""),
    "resources": (GROUP, ""),
    "tunnel": (GROUP, ""),
    "tunnel listener": (GROUP, ""),
    "tunnel route": (GROUP, ""),
    "tools": (GROUP, ""),

    # Lifecycle
    "status": (LIVE, ""),
    "up": (LIVE, ""),
    "down": (LIVE, ""),
    "suspend": (LIVE, ""),
    "snapshot": (LIVE, "create + list"),
    "restore": (LIVE, ""),
    "provision": (LIVE, "re-runs provision.ps1 in the guest"),
    "setup": (EXCLUDED, "rebuilds the VM from scratch; driven by the rebuild "
                        "procedure, not the smoke suite"),
    "destroy": (EXCLUDED, "deletes the VM and its storage; see setup"),
    "vnc": (EXCLUDED, "launches virt-manager, a GUI application"),

    # Execute
    "exec": (LIVE, ""),
    "powershell": (LIVE, ""),
    "shell": (EXCLUDED, "interactive ConPTY session; needs a TTY"),
    "ssh": (EXCLUDED, "interactive SSH session; needs a TTY"),
    "eventlogs": (LIVE, ""),
    "eventlogs clear": (LIVE, ""),
    "jobs list": (LIVE, ""),
    "jobs output": (LIVE, ""),
    "jobs kill": (LIVE, ""),
    "msi": (LIVE, "argument validation only — installing a package mutates "
                  "the guest in ways the suite cannot undo"),

    # Files
    "tools list": (LIVE, ""),
    "tools add": (LIVE, ""),
    "tools remove": (LIVE, ""),
    "upload": (LIVE, ""),
    "iso status": (LIVE, ""),
    "iso download": (EXCLUDED, "multi-GB download from Microsoft's CDN"),

    # Network
    "net status": (LIVE, "including the VM-off next-boot path"),
    "net isolate": (LIVE, "including the re-isolate idempotency case and "
                          "clearing a persistent unplug"),
    "net connect": (LIVE, "including clearing the next-boot link state"),
    "net unplug": (LIVE, "including reboot- and power-cycle persistence"),
    "dns view": (LIVE, ""),
    "dns set": (LIVE, ""),
    "dns sync": (LIVE, ""),
    "hosts view": (LIVE, ""),
    "hosts add": (LIVE, ""),
    "hosts set": (LIVE, ""),
    "hosts delete": (LIVE, "including the nothing-to-remove case"),
    "domain join": (EXCLUDED, "needs a reachable Active Directory domain "
                              "controller and credentials"),
    "domain leave": (EXCLUDED, "needs a domain-joined guest; see domain join"),

    # Active Directory
    "ad": (GROUP, ""),
    "ad promote": (EXCLUDED, "promotes to DC; irreversible within the suite"),
    "ad demote": (EXCLUDED, "requires a promoted DC; see ad promote"),
    "ad status": (EXCLUDED, "requires Windows Server; AD DS query"),
    "ad dfs": (GROUP, ""),
    "ad dfs create": (EXCLUDED, "requires a promoted DC with DFS feature"),
    "ad dfs add-target": (EXCLUDED, "requires a promoted DC with DFS namespace"),
    "ad dfs delete": (EXCLUDED, "requires a promoted DC with DFS namespace"),
    "ad dfs list": (EXCLUDED, "requires a promoted DC with DFS feature"),
    "ad user": (GROUP, ""),
    "ad user create": (EXCLUDED, "requires a promoted DC"),
    "ad user delete": (EXCLUDED, "requires a promoted DC"),
    "ad user list": (EXCLUDED, "requires a promoted DC"),
    "ad user enable": (EXCLUDED, "requires a promoted DC"),
    "ad user disable": (EXCLUDED, "requires a promoted DC"),
    "ad user reset-password": (EXCLUDED, "requires a promoted DC"),
    "ad user unlock": (EXCLUDED, "requires a promoted DC"),
    "ad group": (GROUP, ""),
    "ad group create": (EXCLUDED, "requires a promoted DC"),
    "ad group delete": (EXCLUDED, "requires a promoted DC"),
    "ad group list": (EXCLUDED, "requires a promoted DC"),
    "ad group add-member": (EXCLUDED, "requires a promoted DC"),
    "ad group remove-member": (EXCLUDED, "requires a promoted DC"),
    "ad ou": (GROUP, ""),
    "ad ou create": (EXCLUDED, "requires a promoted DC"),
    "ad ou delete": (EXCLUDED, "requires a promoted DC"),
    "ad ou list": (EXCLUDED, "requires a promoted DC"),
    "ad gpo": (GROUP, ""),
    "ad gpo create": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad gpo edit": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad gpo remove": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad gpo list": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad gpo link": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad gpo gpupdate": (EXCLUDED, "requires a promoted DC"),
    "ad computer": (GROUP, ""),
    "ad computer list": (EXCLUDED, "requires a promoted DC"),

    # Share / user
    "share": (GROUP, ""),
    "user": (GROUP, ""),
    "share create": (LIVE, ""),
    "share delete": (LIVE, "including --purge"),
    "share list": (LIVE, ""),
    "share grant": (LIVE, ""),
    "share revoke": (LIVE, ""),
    "share ls": (LIVE, ""),
    "share mkdir": (LIVE, ""),
    "share write": (LIVE, "both --content and --source paths"),
    "share rm": (LIVE, ""),
    "user create": (LIVE, ""),
    "user delete": (LIVE, ""),
    "user list": (LIVE, ""),

    # Target
    "applocker status": (LIVE, ""),
    "applocker enable": (LIVE, ""),
    "applocker disable": (LIVE, ""),
    "autologin status": (LIVE, ""),
    "autologin enable": (LIVE, ""),
    "autologin disable": (LIVE, ""),
    "av status": (LIVE, ""),
    "av enable": (LIVE, ""),
    "av disable": (LIVE, "reboots the guest"),
    "hvci": (GROUP, ""),
    "hvci status": (LIVE, ""),
    "hvci disable": (LIVE, "reboots the guest"),
    "hvci enable": (LIVE, "reboots the guest"),

    # Malware Analysis
    "capture start": (LIVE, "via dumpcap, which Kali's Wireshark package "
                            "grants cap_net_raw to for the wireshark group "
                            "— no root needed. Falls back to tcpdump "
                            "(needs root) when dumpcap isn't installed"),
    "capture stop": (LIVE, ""),
    "capture status": (LIVE, ""),
    "tunnel up": (EXCLUDED, "requires ligolo-proxy on PATH, a running VM, "
                            "and a reachable target network"),
    "tunnel down": (EXCLUDED, "requires a running tunnel"),
    "tunnel status": (LIVE, ""),
    "tunnel route add": (EXCLUDED, "requires a running tunnel"),
    "tunnel route rm": (EXCLUDED, "requires a running tunnel"),

    "sinkhole start": (LIVE, "on an unprivileged high port; the default :53 "
                             "bind needs root or a lowered "
                             "ip_unprivileged_port_start, same idea as "
                             "capture start needing dumpcap's capability"),
    "sinkhole stop": (LIVE, ""),
    "sinkhole status": (LIVE, ""),
    "sinkhole log": (LIVE, ""),
    "sinkhole inetsim": (LIVE, ""),
    "sinkhole _serve": (EXCLUDED, "internal foreground entrypoint `start` "
                                  "re-execs into as a detached process; it "
                                  "blocks serving DNS until SIGTERM, so "
                                  "invoking it directly would hang the "
                                  "suite"),
    "detonate check": (LIVE, "read-only preflight; run under an explicit "
                             "net isolate so the hard gate passes"),

    # Integrations
    "binfmt status": (LIVE, ""),
    "binfmt enable": (EXCLUDED, "writes to /proc/sys/fs/binfmt_misc as root; "
                                "a host-level change the suite must not make"),
    "binfmt disable": (EXCLUDED, "see binfmt enable"),
    "mcp": (EXCLUDED, "starts a blocking stdio server; the tools it serves are "
                      "covered directly in test_e2e_live.py"),
    "office": (EXCLUDED, "needs a licensed Microsoft Office installer image"),

    # kdbg
    "kdbg doctor": (LIVE, "non-disruptive debugger readiness and catalog report"),
    "kdbg cet-status": (LIVE, "read-only debugger safety preflight"),
    "kdbg prepare": (LIVE, "confirmation-refusal path only; does not change policy"),
    "kdbg restore-cet": (LIVE, "confirmation-refusal path only; does not change policy"),
    "kdbg start": (LIVE, ""),
    "kdbg stop": (LIVE, ""),
    "kdbg status": (LIVE, ""),
    "kdbg pagewalk": (
        EXCLUDED,
        "config-only toggle (status/on/off) persisted via cfg.persist; the CR3 "
        "page-walk read path itself is unit-tested (tests/test_kdbg_memory.py)",
    ),
    "kdbg context": (
        EXCLUDED,
        "same daemon operation is exercised live through kdbg_context; CLI JSON is unit-tested",
    ),
    "kdbg symbols": (LIVE, "downloads and parses the nt PDB"),
    "kdbg sym": (LIVE, ""),
    "kdbg struct": (LIVE, ""),
    "kdbg ps": (LIVE, ""),
    "kdbg vad": (LIVE, "PDB-backed bounded user VAD lookup/map"),
    "kdbg vad-extract": (LIVE, "one-stop immutable process-VAD byte artifact"),
    "kdbg token": (LIVE, "exact-PDB primary token evidence"),
    "kdbg handles": (LIVE, "validated handle-table root and fail-closed entry support"),
    "kdbg object": (LIVE, "exact-PDB object-header evidence from a caller-proven pointer"),
    "kdbg capture": (LIVE, "one-stop immutable process/system capture"),
    "kdbg capture diff": (LIVE, "offline diff of live-generated capture artifacts"),
    "kdbg threads": (LIVE, "validated ETHREAD ownership and scheduler metadata"),
    "kdbg thread-triage": (LIVE, "one bounded complete-or-explicitly-partial global scheduler view"),
    "kdbg thread-baseline": (LIVE, "explicit complete host-side ETHREAD baseline"),
    "kdbg thread-diff": (LIVE, "bounded one-stop ETHREAD delta against an explicit baseline"),
    "kdbg triage": (LIVE, "one bounded coherent process-research snapshot"),
    "kdbg lm": (LIVE, ""),
    "kdbg base": (LIVE, ""),
    "kdbg session": (LIVE, ""),
    "kdbg target-status": (LIVE, "bounded captured-process identity probe"),
    "kdbg attach": (LIVE, ""),
    "kdbg bp-intent-add": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg bp-intents": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg bp-intent-rm": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg detach": (LIVE, "asserts the guest is not left paused"),
    "kdbg resume": (LIVE, ""),
    "kdbg user-lm": (LIVE, ""),
    "kdbg user-symbols": (LIVE, ""),
    "kdbg search": (EXCLUDED, "offline exact-PE discovery is covered by local static-search integration and CLI unit tests"),
    "kdbg read-va": (LIVE, ""),
    "kdbg regs": (LIVE, "requires an attached session"),
    "kdbg decomp": (LIVE, "exact cached ntdll mapped from a live target VA"),
    "kdbg decomp-status": (LIVE, "read-only Docker/API/cache status"),
    "kdbg ghidra install": (EXCLUDED, "one-time 570 MB network image build; covered by the dedicated real Docker integration"),
    "kdbg ghidra run": (LIVE, "start and API-check the private container"),
    "kdbg ghidra status": (LIVE, "read-only image/container/API status"),
    "kdbg ghidra cache": (LIVE, "read-only content-cache inventory"),
    "kdbg ghidra prune": (EXCLUDED, "destructive apply requires explicit policy; unit-tested dry-run and deletion"),
    "kdbg ghidra repair": (EXCLUDED, "resets one exact Ghidra project cache; unit and real Docker integration tested"),
    "kdbg ghidra prepare": (LIVE, "offline exact-artifact analysis while the VM runs"),
    "kdbg ghidra prepare-status": (LIVE, "durable background preparation status"),
    "kdbg ghidra cancel": (EXCLUDED, "requires an active analysis/job; request and token cancellation are unit, real-process, Docker, and manual-live tested"),
    "kdbg ghidra stop": (LIVE, "stop container while preserving caches"),
    "kdbg mem": (LIVE, ""),
    "kdbg stack": (LIVE, ""),
    "kdbg bt": (LIVE, ""),
    "kdbg bps": (LIVE, ""),
    "kdbg bp": (LIVE, ""),
    "kdbg bp-trace": (EXCLUDED, "action trace querying is covered by CLI unit "
                                      "and real daemon-socket integration tests"),
    "kdbg rm": (LIVE, ""),
    "kdbg user-bp": (LIVE, "argument validation only"),
    "kdbg cont": (EXCLUDED, "blocks until a breakpoint fires or its budget "
                            "expires; leaves the guest halted on timeout"),
    "kdbg cont-start": (EXCLUDED, "continues the guest asynchronously; durable "
                                  "worker lifecycle is socket-integrated"),
    "kdbg cont-poll": (EXCLUDED, "paired with cont-start; socket-integrated"),
    "kdbg cont-cancel": (EXCLUDED, "paired with cont-start; socket-integrated"),
    "kdbg step": (EXCLUDED, "single-steps a halted guest; see kdbg cont"),
    "kdbg interrupt": (EXCLUDED, "halts the guest CPU; see kdbg cont"),

    # Perf tuning
    "perf disable": (LIVE, ""),
    "perf enable": (LIVE, ""),
    "perf status": (LIVE, ""),

    # Proxy (chisel SOCKS5)
    "proxy up": (EXCLUDED, "requires chisel on PATH and a running VM"),
    "proxy down": (LIVE, ""),
    "proxy status": (LIVE, ""),

    # VM resources
    "resources set": (EXCLUDED, "requires VM shut off; covered by test_resources_e2e"),
    "resources status": (LIVE, ""),

    # Tunnel enhancements
    "tunnel listener add": (EXCLUDED, "requires a running ligolo tunnel with agent"),
    "tunnel listener ls": (EXCLUDED, "requires a running ligolo tunnel"),
    "tunnel listener rm": (EXCLUDED, "requires a running ligolo tunnel with listener"),
    "tunnel route ls": (LIVE, ""),
}


# ─── MCP tools ──────────────────────────────────────────────────────────────

MCP_COVERAGE: dict[str, tuple[str, str]] = {
    "exec": (LIVE, "including credentialed local-user execution"),
    "python": (LIVE, ""),
    "powershell": (LIVE, ""),
    "job_result": (LIVE, "retrieves a background exec/python/powershell job"),
    "ps": (LIVE, ""),
    "ioctl": (LIVE, "error path — a real device IOCTL depends on a driver "
                    "that is not part of a stock image"),
    "reg_query": (LIVE, ""),
    "reg_set": (LIVE, ""),
    "reg_delete": (LIVE, ""),
    "eventlogs": (LIVE, ""),
    "eventlogs_clear": (LIVE, ""),
    "upload": (LIVE, ""),
    "file_copy": (LIVE, ""),
    "mem_read": (LIVE, ""),
    "service_start": (LIVE, ""),
    "service_stop": (LIVE, ""),
    "av_status": (LIVE, ""),
    "av_enable": (LIVE, ""),
    "av_disable": (EXCLUDED, "reboots the guest mid-suite; the CLI path "
                             "`av disable` covers the same shared code"),
    "hvci_status": (LIVE, ""),
    "hvci_disable": (EXCLUDED, "reboots the guest mid-suite; the CLI path "
                               "`hvci disable` covers the same shared code"),
    "hvci_enable": (EXCLUDED, "reboots the guest mid-suite; the CLI path "
                              "`hvci enable` covers the same shared code"),
    "vm_up": (LIVE, ""),
    "vm_down": (LIVE, ""),
    "vm_status": (LIVE, ""),
    "applocker_status": (LIVE, ""),
    "applocker_enable": (LIVE, ""),
    "applocker_disable": (LIVE, "paired with enable; reboot is part of the test"),
    "net_isolate": (LIVE, ""),
    "net_connect": (LIVE, ""),
    "tunnel_up": (EXCLUDED, "requires ligolo-proxy on PATH, a running VM, "
                            "and a reachable target network"),
    "tunnel_down": (LIVE, ""),
    "tunnel_route": (EXCLUDED, "requires a running tunnel"),
    "tunnel_status": (LIVE, ""),
    "tunnel_routes": (LIVE, ""),
    "tunnel_listener": (EXCLUDED, "requires a running ligolo tunnel with agent"),
    "tunnel_listeners": (EXCLUDED, "requires a running ligolo tunnel"),

    # Perf tuning
    "perf_disable": (LIVE, ""),
    "perf_enable": (LIVE, ""),
    "perf_status": (LIVE, ""),

    # Proxy (chisel SOCKS5)
    "proxy_up": (EXCLUDED, "requires chisel on PATH and a running VM"),
    "proxy_down": (LIVE, ""),
    "proxy_status": (LIVE, ""),

    # VM resources
    "vm_resources": (LIVE, ""),
    "vm_resources_set": (EXCLUDED, "requires VM shut off; covered by test_resources_e2e"),
    "net_unplug": (LIVE, "including the persistent (next-boot) write"),
    "net_status": (LIVE, ""),

    # Share / user
    "share_create": (LIVE, ""),
    "share_delete": (LIVE, "including purge confirmation guard"),
    "share_list": (LIVE, ""),
    "share_grant": (LIVE, ""),
    "share_revoke": (LIVE, ""),
    "share_ls": (LIVE, ""),
    "share_mkdir": (LIVE, ""),
    "share_write": (LIVE, "both inline content and source upload"),
    "share_rm": (LIVE, "confirmation guard"),
    "user_create": (LIVE, ""),
    "user_delete": (LIVE, "confirmation guard"),
    "user_list": (LIVE, ""),

    # Share / user
    "share_create": (LIVE, ""),
    "share_delete": (LIVE, "including purge confirmation guard"),
    "share_list": (LIVE, ""),
    "share_grant": (LIVE, ""),
    "share_revoke": (LIVE, ""),
    "share_ls": (LIVE, ""),
    "share_mkdir": (LIVE, ""),
    "share_write": (LIVE, "both inline content and source upload"),
    "share_rm": (LIVE, "confirmation guard"),
    "user_create": (LIVE, ""),
    "user_delete": (LIVE, "confirmation guard"),
    "user_list": (LIVE, ""),

    # Active Directory
    "ad_promote": (EXCLUDED, "promotes to DC; irreversible within the suite"),
    "ad_demote": (EXCLUDED, "requires a promoted DC"),
    "ad_status": (EXCLUDED, "requires Windows Server"),
    "ad_user_create": (EXCLUDED, "requires a promoted DC"),
    "ad_user_delete": (EXCLUDED, "requires a promoted DC"),
    "ad_user_list": (EXCLUDED, "requires a promoted DC"),
    "ad_user_enable": (EXCLUDED, "requires a promoted DC"),
    "ad_user_disable": (EXCLUDED, "requires a promoted DC"),
    "ad_user_reset_password": (EXCLUDED, "requires a promoted DC"),
    "ad_user_unlock": (EXCLUDED, "requires a promoted DC"),
    "ad_group_create": (EXCLUDED, "requires a promoted DC"),
    "ad_group_delete": (EXCLUDED, "requires a promoted DC"),
    "ad_group_list": (EXCLUDED, "requires a promoted DC"),
    "ad_group_add_member": (EXCLUDED, "requires a promoted DC"),
    "ad_group_remove_member": (EXCLUDED, "requires a promoted DC"),
    "ad_ou_create": (EXCLUDED, "requires a promoted DC"),
    "ad_ou_delete": (EXCLUDED, "requires a promoted DC"),
    "ad_ou_list": (EXCLUDED, "requires a promoted DC"),
    "ad_gpo_create": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad_gpo_edit": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad_gpo_remove": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad_gpo_list": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad_gpo_link": (EXCLUDED, "requires a promoted DC with GPMC"),
    "ad_gpo_gpupdate": (EXCLUDED, "requires a promoted DC"),
    "ad_dfs_create": (EXCLUDED, "requires a promoted DC with DFS"),
    "ad_dfs_add_target": (EXCLUDED, "requires a promoted DC with DFS"),
    "ad_dfs_delete": (EXCLUDED, "requires a promoted DC with DFS"),
    "ad_dfs_list": (EXCLUDED, "requires a promoted DC with DFS"),
    "ad_computer_list": (EXCLUDED, "requires a promoted DC"),

    # Named-pipe broker
    "pipe_list": (LIVE, ""),
    "pipe_info": (LIVE, ""),
    "pipe_connect": (LIVE, ""),
    "pipe_open": (LIVE, ""),
    "pipe_send": (LIVE, ""),
    "pipe_recv": (LIVE, ""),
    "pipe_close": (LIVE, "including the double-close case"),

    # kdbg
    "kdbg_doctor": (LIVE, "non-disruptive debugger readiness and catalog report"),
    "kdbg_cet_status": (LIVE, "read-only debugger safety preflight"),
    "kdbg_prepare": (LIVE, "confirmation-refusal path only; does not change policy"),
    "kdbg_restore_cet": (LIVE, "confirmation-refusal path only; does not change policy"),
    "kdbg_start": (LIVE, ""),
    "kdbg_stop": (LIVE, ""),
    "kdbg_status": (LIVE, ""),
    "kdbg_session": (LIVE, ""),
    "kdbg_target_status": (LIVE, "bounded captured-process identity probe"),
    "kdbg_symbols_load": (LIVE, ""),
    "kdbg_sym": (LIVE, ""),
    "kdbg_struct": (LIVE, ""),
    "kdbg_ps": (LIVE, ""),
    "kdbg_vad": (LIVE, "PDB-backed bounded user VAD lookup/map"),
    "kdbg_vad_extract": (LIVE, "one-stop immutable process-VAD byte artifact"),
    "kdbg_token": (LIVE, "exact-PDB primary token evidence"),
    "kdbg_handles": (LIVE, "validated handle-table root and fail-closed entry support"),
    "kdbg_object": (LIVE, "exact-PDB object-header evidence from a caller-proven pointer"),
    "kdbg_capture": (LIVE, "one-stop immutable process/system capture"),
    "kdbg_capture_diff": (LIVE, "offline diff of live-generated capture artifacts"),
    "kdbg_threads": (LIVE, "validated ETHREAD ownership and scheduler metadata"),
    "kdbg_thread_triage": (LIVE, "bounded global scheduler rankings with explicit scope"),
    "kdbg_thread_baseline": (LIVE, "explicit complete host-side ETHREAD baseline"),
    "kdbg_thread_diff": (LIVE, "bounded one-stop ETHREAD delta against an explicit baseline"),
    "kdbg_triage": (LIVE, "one bounded coherent process-research snapshot"),
    "kdbg_lm": (LIVE, ""),
    "kdbg_base_refresh": (LIVE, ""),
    "kdbg_attach": (LIVE, ""),
    "kdbg_bp_intent_add": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg_bp_intents": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg_bp_intent_remove": (LIVE, "offline durable intent storage and explicit application"),
    "kdbg_detach": (LIVE, "asserts the guest is not left paused"),
    "kdbg_resume": (LIVE, ""),
    "kdbg_user_lm": (LIVE, ""),
    "kdbg_user_symbols_load": (LIVE, ""),
    "kdbg_search": (EXCLUDED, "offline exact-PE discovery is covered by local static-search integration and MCP unit tests"),
    "kdbg_read_va": (LIVE, ""),
    "kdbg_regs": (LIVE, ""),
    "kdbg_mem": (LIVE, ""),
    "kdbg_stack": (LIVE, ""),
    "kdbg_bt": (LIVE, ""),
    "kdbg_context": (LIVE, "one-call epoch-pinned stop triage"),
    "kdbg_bps": (LIVE, ""),
    "kdbg_bp": (LIVE, ""),
    "kdbg_bp_trace": (
        EXCLUDED,
        "requires attached daemon with action bp; socket-integrated and live-verified",
    ),
    "kdbg_rm": (LIVE, ""),
    "kdbg_disasm": (LIVE, ""),
    "kdbg_decomp": (LIVE, "exact cached ntdll mapped from a live target VA"),
    "kdbg_decomp_status": (LIVE, "read-only Docker/API/cache status"),
    "kdbg_decomp_cache": (LIVE, "read-only content-cache inventory"),
    "kdbg_decomp_cache_prune": (EXCLUDED, "destructive apply requires explicit policy; unit-tested dry-run and deletion"),
    "kdbg_decomp_cache_repair": (EXCLUDED, "resets one exact Ghidra project cache; unit and real Docker integration tested"),
    "kdbg_decomp_prepare": (LIVE, "offline exact-artifact analysis while the VM runs"),
    "kdbg_decomp_prepare_status": (LIVE, "durable background preparation status"),
    "kdbg_decomp_cancel": (EXCLUDED, "requires an active analysis/job; request and token cancellation are unit, real-process, Docker, and manual-live tested"),
    "kdbg_ghidra_install": (EXCLUDED, "one-time 570 MB network image build; covered by the dedicated real Docker integration"),
    "kdbg_ghidra_run": (LIVE, "start and API-check the private container"),
    "kdbg_ghidra_stop": (LIVE, "stop container while preserving caches"),
    "kdbg_write_mem": (EXCLUDED, "writes into live kernel memory; a wrong "
                                 "address or a misparsed read-back would "
                                 "destabilize the guest mid-suite for no "
                                 "coverage the RSP-level tests do not give"),
    "kdbg_cont": (EXCLUDED, "blocks until a breakpoint fires or its budget "
                            "expires; leaves the guest halted on timeout"),
    "kdbg_cont_start": (LIVE, "start a durable continue against the live VM"),
    "kdbg_cont_poll": (LIVE, "poll the durable live continue token"),
    "kdbg_cont_cancel": (LIVE, "interrupt and cancel the live continue"),
    "kdbg_step": (EXCLUDED, "single-steps a halted guest; see kdbg_cont"),
    "kdbg_interrupt": (EXCLUDED, "halts the guest CPU; see kdbg_cont"),
}


def statuses(coverage: dict[str, tuple[str, str]], status: str) -> set[str]:
    return {name for name, (st, _) in coverage.items() if st == status}


# ─── Unit coverage backing each live exclusion ──────────────────────────────
# Excluding something from the live suite is only acceptable if it is tested
# some other way. Each EXCLUDED entry above names the unit test file that
# covers it here, and test_e2e_coverage.py enforces that the mapping is
# complete and that the files exist — so "excluded" can never quietly become
# "untested".

CLI_EXCLUSION_UNIT_TESTS: dict[str, str] = {
    "sinkhole _serve": "tests/test_sinkhole.py",
    "setup": "tests/test_installer.py",
    "destroy": "tests/test_destroy.py",
    "vnc": "tests/test_status.py",
    "shell": "tests/test_shell.py",
    "ssh": "tests/test_shell.py",
    "iso download": "tests/test_iso.py",
    "domain join": "tests/test_network.py",
    "domain leave": "tests/test_network.py",
    "ad promote": "tests/test_ad.py",
    "ad demote": "tests/test_ad.py",
    "ad status": "tests/test_ad.py",
    "ad dfs create": "tests/test_ad.py",
    "ad dfs add-target": "tests/test_ad.py",
    "ad dfs delete": "tests/test_ad.py",
    "ad dfs list": "tests/test_ad.py",
    "ad user create": "tests/test_ad.py",
    "ad user delete": "tests/test_ad.py",
    "ad user list": "tests/test_ad.py",
    "ad user enable": "tests/test_ad_objects.py",
    "ad user disable": "tests/test_ad_objects.py",
    "ad user reset-password": "tests/test_ad_objects.py",
    "ad user unlock": "tests/test_ad_objects.py",
    "ad group create": "tests/test_ad.py",
    "ad group delete": "tests/test_ad.py",
    "ad group list": "tests/test_ad.py",
    "ad group add-member": "tests/test_ad.py",
    "ad group remove-member": "tests/test_ad.py",
    "ad ou create": "tests/test_ad.py",
    "ad ou delete": "tests/test_ad.py",
    "ad ou list": "tests/test_ad.py",
    "ad gpo create": "tests/test_ad.py",
    "ad gpo edit": "tests/test_ad.py",
    "ad gpo remove": "tests/test_ad.py",
    "ad gpo list": "tests/test_ad.py",
    "ad gpo link": "tests/test_ad.py",
    "ad gpo gpupdate": "tests/test_ad_objects.py",
    "ad computer list": "tests/test_ad.py",
    "binfmt enable": "tests/test_binfmt.py",
    "binfmt disable": "tests/test_binfmt.py",
    "mcp": "tests/test_mcp.py",
    "office": "tests/test_office.py",
    "kdbg cont": "tests/test_kdbg_daemon.py",
    "kdbg cont-start": "tests/test_kdbg_continue_job.py",
    "kdbg cont-poll": "tests/test_kdbg_continue_job.py",
    "kdbg cont-cancel": "tests/test_kdbg_continue_job.py",
    "kdbg step": "tests/test_kdbg_daemon.py",
    "kdbg pagewalk": "tests/test_kdbg_memory.py",
    "kdbg interrupt": "tests/test_kdbg_daemon.py",
    "kdbg context": "tests/test_kdbg_daemon.py",
    "kdbg bp-trace": "tests/test_kdbg.py",
    "kdbg search": "tests/test_kdbg_static_search.py",
    "kdbg ghidra install": "tests/test_kdbg_decomp_docker.py",
    "kdbg ghidra prune": "tests/test_kdbg_decomp_hardening.py",
    "kdbg ghidra repair": "tests/test_kdbg_decomp_hardening.py",
    "kdbg ghidra cancel": "tests/test_kdbg_decomp_prepare.py",
    "tunnel up": "tests/test_tunnel.py",
    "tunnel down": "tests/test_tunnel.py",
    "tunnel route add": "tests/test_tunnel.py",
    "tunnel route rm": "tests/test_tunnel.py",
    "tunnel listener add": "tests/test_tunnel.py",
    "tunnel listener ls": "tests/test_tunnel.py",
    "tunnel listener rm": "tests/test_tunnel.py",
    "proxy up": "tests/test_proxy.py",
    "resources set": "tests/test_resources.py",
}

MCP_EXCLUSION_UNIT_TESTS: dict[str, str] = {
    "av_disable": "tests/test_mcp.py",
    "hvci_disable": "tests/test_hvci.py",
    "hvci_enable": "tests/test_hvci.py",
    "kdbg_write_mem": "tests/test_kdbg_rsp.py",
    "kdbg_cont": "tests/test_mcp.py",
    "kdbg_step": "tests/test_mcp.py",
    "kdbg_interrupt": "tests/test_mcp.py",
    "kdbg_bp_trace": "tests/test_kdbg_trace.py",
    "kdbg_search": "tests/test_kdbg_static_search.py",
    "kdbg_ghidra_install": "tests/test_kdbg_decomp_docker.py",
    "kdbg_decomp_cache_prune": "tests/test_kdbg_decomp_hardening.py",
    "kdbg_decomp_cache_repair": "tests/test_kdbg_decomp_hardening.py",
    "kdbg_decomp_cancel": "tests/test_kdbg_decomp_prepare.py",
    "ad_promote": "tests/test_ad_mcp.py",
    "ad_demote": "tests/test_ad_mcp.py",
    "ad_status": "tests/test_ad_mcp.py",
    "ad_user_create": "tests/test_ad_mcp.py",
    "ad_user_delete": "tests/test_ad_mcp.py",
    "ad_user_list": "tests/test_ad_mcp.py",
    "ad_user_enable": "tests/test_ad_mcp.py",
    "ad_user_disable": "tests/test_ad_mcp.py",
    "ad_user_reset_password": "tests/test_ad_mcp.py",
    "ad_user_unlock": "tests/test_ad_mcp.py",
    "ad_group_create": "tests/test_ad_mcp.py",
    "ad_group_delete": "tests/test_ad_mcp.py",
    "ad_group_list": "tests/test_ad_mcp.py",
    "ad_group_add_member": "tests/test_ad_mcp.py",
    "ad_group_remove_member": "tests/test_ad_mcp.py",
    "ad_ou_create": "tests/test_ad_mcp.py",
    "ad_ou_delete": "tests/test_ad_mcp.py",
    "ad_ou_list": "tests/test_ad_mcp.py",
    "ad_gpo_create": "tests/test_ad_mcp.py",
    "ad_gpo_edit": "tests/test_ad_mcp.py",
    "ad_gpo_remove": "tests/test_ad_mcp.py",
    "ad_gpo_list": "tests/test_ad_mcp.py",
    "ad_gpo_link": "tests/test_ad_mcp.py",
    "ad_gpo_gpupdate": "tests/test_ad_mcp.py",
    "ad_dfs_create": "tests/test_ad_mcp.py",
    "ad_dfs_add_target": "tests/test_ad_mcp.py",
    "ad_dfs_delete": "tests/test_ad_mcp.py",
    "ad_dfs_list": "tests/test_ad_mcp.py",
    "ad_computer_list": "tests/test_ad_mcp.py",
    "tunnel_up": "tests/test_tunnel.py",
    "tunnel_route": "tests/test_tunnel.py",
    "tunnel_listener": "tests/test_tunnel.py",
    "tunnel_listeners": "tests/test_tunnel.py",
    "proxy_up": "tests/test_proxy.py",
    "vm_resources_set": "tests/test_resources.py",
}
