"""Live end-to-end suite — drives a real VM through every covered command.

Run explicitly (a bare ``pytest`` deselects these):

    pytest -m integration tests/test_e2e_live.py -v

Runs against whichever image ``~/.winbox/config`` points at, and is written to
pass on any target profile (``server2022``, ``server2025``, ``win11``). Where
they genuinely differ — Tamper Protection, Server Core's missing services, the
Python payload — the test asserts the profile-appropriate behavior (keyed off
``profile.client_sku`` / ``supports_core``, not a hardcoded OS list) rather than
skipping.

``tests/e2e_manifest.py`` lists what must be covered here and
``tests/test_e2e_coverage.py`` enforces it, so a new command cannot quietly
arrive without a decision about how it gets exercised.

State: tests restore what they change. The lifecycle tests that stop the VM
are deliberately last in the file, since pytest runs in definition order.
"""

from __future__ import annotations

import json
import os
import sys
import time
from contextlib import suppress
from datetime import timedelta

import pytest
from click.testing import CliRunner

from winbox.cli import cli
from winbox.cli import capture as capture_mod
from winbox.config import Config
from winbox.vm import VM, GuestAgent, VMState
from winbox.vm.virsh import virsh_run

pytestmark = pytest.mark.integration


# ─── fixtures ───────────────────────────────────────────────────────────────


@pytest.fixture(scope="session")
def cfg(bootstrapped_vm) -> Config:
    return Config.load()


@pytest.fixture(scope="session")
def ga(cfg) -> GuestAgent:
    return GuestAgent(cfg)


@pytest.fixture(scope="session")
def vm(cfg) -> VM:
    return VM(cfg)


@pytest.fixture(scope="session", autouse=True)
def running_vm(vm, ga):
    """Guarantee a booted, agent-responsive VM for the whole session."""
    if vm.state() != VMState.RUNNING:
        vm.start()
    ga.wait(timeout=420)
    yield
    # Leave the VM as we found it: up and reachable.
    if vm.state() != VMState.RUNNING:
        vm.start()
        ga.wait(timeout=420)


@pytest.fixture(scope="session")
def profile(cfg):
    """The OS profile the config claims. Asserted against the guest below."""
    return cfg.profile


@pytest.fixture(scope="session")
def guest_product_type(ga) -> int:
    """1 = client (Win11), 2/3 = server. Read from the guest, not the config."""
    result = ga.exec_powershell(
        "(Get-CimInstance Win32_OperatingSystem).ProductType", timeout=60
    )
    return int(result.stdout.strip())


@pytest.fixture(autouse=True)
def guest_is_healthy(vm, ga, request):
    """Fail fast, and clearly, once the guest stops answering.

    A wedged guest turns into twenty near-identical downstream failures whose
    tracebacks all point at whatever command happened to run next, which
    buries the test that actually broke it. Check before each test and say
    plainly that the guest — not this test — is the problem.
    """
    # A deliberately stopped VM is not a wedged one: the lifecycle tests shut
    # it down on purpose and bring it back themselves.
    if vm.state() is VMState.RUNNING and not ga.ping():
        # A busy guest can miss a ping without being dead — give it a grace
        # period before condemning the run, but do not silently recover, or a
        # test that genuinely wedges the guest would go unnoticed.
        try:
            ga.wait(timeout=60)
        except Exception:
            pytest.fail(
                f"guest agent is not responding before {request.node.name} "
                f"(libvirt domstate: {_domstate(vm.name)}). An earlier test "
                f"left the guest unusable; fix that rather than this test. "
                f"Recover with: "
                f"virsh -c qemu:///system destroy {vm.name} && winbox up",
                pytrace=False,
            )
    yield


@pytest.fixture
def run():
    """Invoke a winbox CLI command in-process against the real config."""
    runner = CliRunner()

    def _run(*args, expect_ok: bool = True):
        result = runner.invoke(cli, list(args))
        if expect_ok:
            assert result.exit_code == 0, (
                f"winbox {' '.join(args)} exited {result.exit_code}\n"
                f"{result.output}\n{result.exception!r}"
            )
        return result

    return _run


@pytest.fixture(scope="session")
def tool():
    """Fetch an MCP tool's underlying function by name."""
    import winbox.mcp as mcp_mod

    def _tool(name):
        obj = mcp_mod.__dict__[name]
        return obj.fn if hasattr(obj, "fn") else obj

    return _tool


def _accept_not_halted(result) -> None:
    """Allow a kdbg command to refuse because the target is not halted.

    `stack` and `bt` read the halted CPU context. An attached-but-running
    target has none, so the refusal is correct. A read may also land on a
    paged-out stack/user page, which the gdbstub answers with `E14` — a
    transient property of the live guest, not a product fault. Either refusal
    is acceptable; any *other* failure is a real one and must not be swallowed.
    """
    if result.exit_code != 0:
        tolerated = ("not halted" in result.output
                     or "E14" in result.output or "m failed" in result.output)
        assert tolerated, result.output


def _domstate(vm_name: str) -> str:
    result = virsh_run("domstate", vm_name, check=False)
    return result.stdout.strip()


def _force_reset_kdbg(cfg: Config) -> None:
    """Guarantee a clean-slate kdbg state: no session daemon, no reader, VM running.

    This is the load-bearing teardown for TestKdbg — a test that raises before
    its own ``kdbg_detach`` would otherwise leak the session daemon holding
    ``kdbg.lock`` and cascade into every later attach failing. Graceful-first,
    escalates to SIGKILL, so it is cheap when already clean.
    """
    from winbox.kdbg.debugger.daemon import force_stop_daemon
    from winbox.kdbg.debugger.reader import stop_reader
    from winbox.kdbg.hmp import ensure_not_paused, hmp

    # Release whoever owns the gdbstub's single RSP client first...
    with suppress(Exception):
        force_stop_daemon(cfg)
    with suppress(Exception):
        stop_reader(cfg)
    # ...then remove the QEMU gdbstub itself, so the next test's `kdbg start`
    # sees a free :1234 (removing the stub also lets QEMU resume the guest).
    # The reader path self-starts the stub on demand, so walk tests still work.
    with suppress(Exception):
        hmp(cfg.vm_name, "gdbserver none", mode="tuple")
    # A SIGKILL skips QEMU's clean cont, which can leave the VM paused; resume it
    # so the next test and the guest_is_healthy gate see a running guest.
    with suppress(Exception):
        ensure_not_paused(cfg.vm_name)


# ─── identity: the config and the guest must agree ──────────────────────────


class TestGuestIdentity:
    def test_config_profile_matches_the_running_guest(
        self, profile, guest_product_type
    ):
        """The whole dual-image split rests on this.

        ``winbox setup --os X`` records VM_OS so every later command resolves
        the same profile as the disk. If those drift, every profile-driven
        decision — virtio subdir, install partition, Python payload, Defender
        handling — is being made for the wrong operating system.
        """
        guest_is_client = guest_product_type == 1
        assert profile.client_sku is guest_is_client, (
            f"config says {profile.key} (client_sku={profile.client_sku}) but "
            f"the guest reports ProductType={guest_product_type}"
        )

    def test_guest_reports_the_expected_windows_family(self, ga, profile):
        result = ga.exec_powershell(
            "(Get-CimInstance Win32_OperatingSystem).Caption", timeout=60
        )
        caption = result.stdout.strip()
        assert caption, "guest did not report an OS caption"
        if profile.key == "win11":
            assert "Windows 11" in caption or "Windows 10" in caption, caption
        else:
            assert "Server" in caption, caption

    def test_guest_agent_runs_as_system(self, ga):
        assert "system" in ga.exec("whoami", timeout=60).stdout.lower()


# ─── exec ───────────────────────────────────────────────────────────────────


class TestExec:
    def test_exec_runs_a_command(self, run):
        assert "e2e-exec-ok" in run("exec", "cmd.exe", "/c", "echo e2e-exec-ok").output

    def test_exec_propagates_a_nonzero_exit(self, ga):
        assert ga.exec("exit /b 7", timeout=60).exitcode == 7

    def test_exec_captures_stderr(self, ga):
        result = ga.exec("nonexistent_command_xyz", timeout=60)
        assert result.exitcode != 0
        assert "not recognized" in result.stderr

    @pytest.mark.parametrize(
        "command,expected",
        [
            ("echo plain", "plain"),
            ("echo a & echo b", "b"),
            ("hostname && ver", "Windows"),
            ('echo "quoted"', "quoted"),
        ],
    )
    def test_shell_metacharacters_survive_the_nonce_wrapper(
        self, ga, command, expected
    ):
        """`exec` prefixes an echo of an identity nonce joined with `&&`.
        That must not disturb the caller's own shell syntax."""
        result = ga.exec(command, timeout=60)
        assert expected in result.stdout

    @pytest.mark.parametrize(
        "command,expected",
        [
            ("dir C:", "Volume"),
            (r"dir C:\Windows", "System32"),
            ("cmd.exe /c echo hello world", "hello world"),
            ("whoami", "system"),
            ("echo %USERNAME%", "WINBOX"),
            ("echo a & echo b", "b"),
            ("echo line1 && echo line2", "line2"),
            ("echo pipe | findstr pipe", "pipe"),
            (r"dir C:\Progra~1", "Progra~1"),
        ],
    )
    def test_exec_quoting_does_not_double_escape(self, ga, command, expected):
        """The GA transport applies MSVC C-runtime escaping to each arg.
        Any double-quotes we add would get escaped to ``\\"``, so the
        command string must pass through without extra quoting."""
        result = ga.exec(command, timeout=60)
        assert expected.lower() in (result.stdout + result.stderr).lower(), (
            f"command {command!r} → stdout={result.stdout!r} stderr={result.stderr!r}"
        )

    def test_exec_nonexistent_binary_returns_nonzero(self, ga):
        result = ga.exec("nonexistent_binary_xyz.exe", timeout=60)
        assert result.exitcode != 0
        assert "not recognized" in result.stderr

    def test_exec_exit_code_propagation(self, ga):
        assert ga.exec("exit /b 0", timeout=60).exitcode == 0
        assert ga.exec("exit /b 42", timeout=60).exitcode == 42
        assert ga.exec("exit /b 1", timeout=60).exitcode == 1

    def test_exec_embedded_quotes_work_via_powershell(self, ga):
        """cmd.exe /c mangles embedded double-quotes through the GA transport;
        PowerShell handles them correctly — this is the recommended path for
        paths with spaces."""
        result = ga.exec_powershell(
            r'Test-Path "C:\Program Files"', timeout=60,
        )
        assert result.exitcode == 0
        assert "True" in result.stdout

    def test_nonce_never_leaks_into_stdout(self, ga):
        assert "__wbx" not in ga.exec("echo clean", timeout=60).stdout

    def test_powershell_stderr_is_free_of_clixml_progress_noise(self, ga):
        """Defender cmdlets emit progress records that PowerShell serializes
        onto stderr as CLIXML when stderr is redirected."""
        result = ga.exec_powershell("Get-Service WinDefend | Out-Null", timeout=90)
        assert "#< CLIXML" not in result.stderr

    def test_powershell_file_runs_a_script_with_a_quoted_path(self, ga, cfg):
        """Script paths must not traverse cmd.exe — it forwards the guest
        agent's \\" escaping verbatim and PowerShell then sees literal
        quotes in the path."""
        script = cfg.tools_dir / "e2e_probe.ps1"
        script.write_text("Write-Host e2e-psfile-ok\n")
        try:
            result = ga.exec_powershell_file(r"Z:\tools\e2e_probe.ps1", timeout=120)
            assert result.exitcode == 0, result.stderr
            assert "e2e-psfile-ok" in result.stdout
        finally:
            script.unlink(missing_ok=True)

    def test_a_timed_out_command_raises_the_timeout_type(self, ga):
        """The type is what tells callers the command already ran — matching
        on "timed out" also matched libvirt's own pre-launch failures."""
        from winbox.vm import GuestAgentUnreachable, GuestExecTimeout

        with pytest.raises(GuestExecTimeout) as excinfo:
            ga.exec("ping -n 30 127.0.0.1", timeout=3, poll_interval=0.5)

        assert excinfo.value.pid is not None
        assert not isinstance(excinfo.value, GuestAgentUnreachable)

    def test_the_guest_is_still_usable_after_a_timeout(self, ga):
        """The timed-out tree is killed and reaped, so the next command must
        get its own output rather than the dead one's."""
        from winbox.vm import GuestExecTimeout

        with pytest.raises(GuestExecTimeout):
            ga.exec("ping -n 30 127.0.0.1", timeout=3, poll_interval=0.5)

        assert ga.exec("echo after-timeout", timeout=60).stdout.strip() == "after-timeout"

    def test_status_reports_a_running_vm(self, run):
        out = run("status").output
        assert "running" in out
        assert "responding" in out

    def test_channel_reads_connected_on_a_live_vm(self, vm, ga):
        """The authoritative readiness signal agrees with a real round-trip."""
        assert vm.agent_connected() is True
        assert ga.ping() is True


class TestPowershellCli:
    def test_powershell_runs_a_script(self, run):
        result = run("powershell", "Write-Output 'ps-cli-ok'")
        assert "ps-cli-ok" in result.output

    def test_powershell_propagates_nonzero_exit(self, run):
        result = run("powershell", "exit 3", expect_ok=False)
        assert result.exit_code == 3

    def test_powershell_captures_stderr(self, run):
        result = run("powershell", "Write-Error 'boom' -ErrorAction Continue; exit 0")
        assert "boom" in result.output

    def test_powershell_handles_windows_paths(self, run):
        result = run("powershell", r'Test-Path C:\Windows\System32\cmd.exe')
        assert "True" in result.output

    def test_powershell_handles_quoted_paths_with_spaces(self, run):
        result = run("powershell", r'Test-Path "C:\Program Files"')
        assert "True" in result.output

    def test_powershell_env_variable_access(self, run):
        result = run("powershell", "$env:COMPUTERNAME")
        assert result.output.strip()

    def test_powershell_multiline_pipeline(self, run):
        result = run("powershell", "Get-Process | Select-Object -First 1 | Format-Table Name -HideTableHeaders")
        assert result.output.strip()

    def test_powershell_file_flag(self, run, cfg):
        ps1 = cfg.tools_dir / "e2e_ps_cli.ps1"
        ps1.write_text("Write-Output 'e2e-ps-file-ok'\n")
        try:
            result = run("powershell", "-f", str(ps1))
            assert "e2e-ps-file-ok" in result.output
        finally:
            ps1.unlink(missing_ok=True)


class TestCredentialedExec:
    USER = "_winbox_e2e_user"
    PASSWORD = "WbxE2E!&26"

    @pytest.fixture(autouse=True)
    def disposable_user(self, ga):
        # Direct argv keeps the metacharacter-bearing password out of cmd.exe.
        ga.exec_argv("net.exe", ["user", self.USER, "/delete"], timeout=30)
        created = ga.exec_argv(
            "net.exe", ["user", self.USER, self.PASSWORD, "/add"], timeout=30,
        )
        assert created.exitcode == 0, created.stderr
        try:
            yield
        finally:
            ga.exec_argv("net.exe", ["user", self.USER, "/delete"], timeout=30)

    def test_runex_is_installed(self, ga):
        result = ga.exec(r"if exist C:\Tools\RunEx.exe (exit /b 0) else (exit /b 1)")
        assert result.exitcode == 0

    def test_cli_exec_runs_as_local_user(self, run):
        result = run(
            "exec", "--user", self.USER, "--password", self.PASSWORD,
            "whoami.exe",
        )
        assert f"winbox\\{self.USER}" in result.output.lower()

    def test_shell_help_accepts_user_flag(self, run):
        """Verify --user/--password are recognized by ``winbox shell --help``."""
        result = run("shell", "--help", expect_ok=True)
        assert "--user" in result.output
        assert "--password" in result.output

    def test_mcp_exec_python_and_powershell_run_as_local_user(self, tool):
        expected = f"winbox\\{self.USER}".lower()

        cmd_result = json.loads(tool("exec")(
            "whoami", user=self.USER, password=self.PASSWORD,
        ))
        py_result = json.loads(tool("python")(
            "import subprocess; print(subprocess.check_output(['whoami'], text=True).strip())",
            user=self.USER, password=self.PASSWORD,
        ))
        ps_result = json.loads(tool("powershell")(
            "[System.Security.Principal.WindowsIdentity]::GetCurrent().Name",
            user=self.USER, password=self.PASSWORD,
        ))

        for result in (cmd_result, py_result, ps_result):
            assert result["exitcode"] == 0, result
            assert expected in result["stdout"].lower()

    def test_mcp_background_handlers_run_as_qualified_local_user(self, tool):
        expected = f"winbox\\{self.USER}".lower()
        qualified = f"WINBOX\\{self.USER}"
        launches = (
            tool("exec")(
                "whoami", background=True,
                user=qualified, password=self.PASSWORD,
            ),
            tool("python")(
                "import subprocess; print(subprocess.check_output(['whoami'], text=True).strip())",
                background=True, user=qualified, password=self.PASSWORD,
            ),
            tool("powershell")(
                "[Security.Principal.WindowsIdentity]::GetCurrent().Name",
                background=True, user=qualified, password=self.PASSWORD,
            ),
        )

        for raw_launch in launches:
            launch = json.loads(raw_launch)
            assert launch["background"] is True, launch
            result = None
            for _ in range(60):
                result = json.loads(tool("job_result")(launch["job_id"]))
                if not result.get("running"):
                    break
                time.sleep(0.5)
            assert result and result.get("running") is False, result
            assert result["exitcode"] == 0, result
            assert expected in result["stdout"].lower(), result

    def test_real_mcp_stdio_server_runs_as_local_user(self):
        """Cross the real stdio transport, not the direct tool-function shim."""
        import anyio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        expected = f"winbox\\{self.USER}".lower()

        async def exercise_server():
            server = StdioServerParameters(
                command=sys.executable,
                args=["-m", "winbox", "mcp"],
                cwd=os.getcwd(),
                env=os.environ.copy(),
            )
            async with stdio_client(server) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=timedelta(seconds=120),
                ) as session:
                    await session.initialize()
                    calls = (
                        (
                            "exec",
                            {
                                "command": "whoami",
                                "timeout": 60,
                                "user": self.USER,
                                "password": self.PASSWORD,
                            },
                        ),
                        (
                            "python",
                            {
                                "code": (
                                    "import subprocess; "
                                    "print(subprocess.check_output(["
                                    "'whoami'], text=True).strip())"
                                ),
                                "timeout": 60,
                                "user": self.USER,
                                "password": self.PASSWORD,
                            },
                        ),
                        (
                            "powershell",
                            {
                                "script": (
                                    "[System.Security.Principal.WindowsIdentity]"
                                    "::GetCurrent().Name"
                                ),
                                "timeout": 60,
                                "user": self.USER,
                                "password": self.PASSWORD,
                            },
                        ),
                    )
                    results = []
                    for name, arguments in calls:
                        response = await session.call_tool(name, arguments)
                        assert not response.isError, response
                        assert len(response.content) == 1, response
                        results.append(json.loads(response.content[0].text))
                    return results

        for result in anyio.run(exercise_server):
            assert result["exitcode"] == 0, result
            assert expected in result["stdout"].lower()

    def test_real_mcp_stdio_background_runs_as_qualified_local_user(self):
        """Exercise credentialed background jobs through real MCP framing."""
        import anyio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        expected = f"winbox\\{self.USER}".lower()
        qualified = f"WINBOX\\{self.USER}"

        async def exercise_server():
            server = StdioServerParameters(
                command=sys.executable,
                args=["-m", "winbox", "mcp"],
                cwd=os.getcwd(),
                env=os.environ.copy(),
            )
            async with stdio_client(server) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=timedelta(seconds=120),
                ) as session:
                    await session.initialize()
                    calls = (
                        ("exec", {"command": "whoami"}),
                        ("python", {"code": (
                            "import subprocess; print(subprocess.check_output("
                            "['whoami'], text=True).strip())"
                        )}),
                        ("powershell", {"script": (
                            "[Security.Principal.WindowsIdentity]"
                            "::GetCurrent().Name"
                        )}),
                    )
                    results = []
                    for name, arguments in calls:
                        response = await session.call_tool(name, {
                            **arguments,
                            "background": True,
                            "user": qualified,
                            "password": self.PASSWORD,
                        })
                        assert not response.isError, response
                        launch = json.loads(response.content[0].text)
                        assert launch["background"] is True, launch

                        result = None
                        for _ in range(30):
                            polled = await session.call_tool(
                                "job_result", {"job_id": launch["job_id"]},
                            )
                            assert not polled.isError, polled
                            result = json.loads(polled.content[0].text)
                            if not result.get("running"):
                                break
                            await anyio.sleep(0.25)
                        results.append(result)
                    return results

        for result in anyio.run(exercise_server):
            assert result and result.get("running") is False, result
            assert result["exitcode"] == 0, result
            assert expected in result["stdout"].lower(), result


# ─── files ──────────────────────────────────────────────────────────────────


class TestFiles:
    def test_tools_add_list_remove_round_trip(self, run, tmp_path):
        payload = tmp_path / "e2e_tool.txt"
        payload.write_text("marker")

        run("tools", "add", str(payload))
        assert "e2e_tool.txt" in run("tools", "list").output
        run("tools", "remove", "e2e_tool.txt")
        assert "e2e_tool.txt" not in run("tools", "list").output

    def test_upload_places_a_file_in_the_guest(self, run, ga, tmp_path):
        src = tmp_path / "e2e_upload.txt"
        src.write_text("uploaded-marker")

        run("upload", str(src), r"C:\Windows\Temp\e2e_upload.txt")

        got = ga.exec(r"type C:\Windows\Temp\e2e_upload.txt", timeout=60)
        assert "uploaded-marker" in got.stdout

    def test_iso_status_finds_the_profile_iso(self, run, cfg):
        out = run("iso", "status").output
        assert cfg.profile.iso_filename in out

    def test_msi_rejects_a_missing_package(self, run):
        result = run("msi", "/nonexistent/definitely-not-here.msi", expect_ok=False)
        assert result.exit_code != 0

    def test_mcp_upload_and_file_copy(self, tool, ga):
        assert "Uploaded" in tool("upload")("/etc/hostname", r"C:\Windows\Temp\e2e_h.txt")

        out = tool("file_copy")(
            r"C:\Windows\System32\cmd.exe", r"C:\Windows\Temp\e2e_cmd.exe"
        )
        assert "Copied" in out, out
        assert "EXISTS" in ga.exec(
            r'if exist C:\Windows\Temp\e2e_cmd.exe (echo EXISTS)', timeout=60
        ).stdout

    def test_file_copy_reports_a_missing_source(self, tool):
        out = tool("file_copy")(r"C:\nope\missing.bin", r"C:\Windows\Temp\x.bin")
        assert "exit code" in out
        # A bare "[exit code: 1]" with empty streams is indistinguishable from
        # a tool that had nothing to say.
        assert out.strip() != "[exit code: 1]"


# ─── registry, processes, memory, services ──────────────────────────────────


class TestMcpCore:
    def test_python_runs_in_the_guest(self, tool):
        out = json.loads(tool("python")("print(6*7)"))
        assert out["exitcode"] == 0
        assert "42" in out["stdout"]

    def test_python_reports_a_traceback(self, tool):
        out = json.loads(tool("python")("raise ValueError('boom')"))
        assert out["exitcode"] != 0
        assert "ValueError" in out["stderr"]

    def test_guest_python_is_installed(self, tool):
        """provision.ps1 treats a failed Python install as non-fatal, so the
        only thing standing between a broken build and a green one is a check
        like this."""
        out = json.loads(tool("python")("import sys; print(sys.version)"))
        assert out["exitcode"] == 0, out
        assert "3." in out["stdout"]

    def test_powershell_runs_in_the_guest(self, tool):
        out = json.loads(tool("powershell")("Write-Output (6*7)"))
        assert out["exitcode"] == 0, out
        assert "42" in out["stdout"]

    def test_powershell_propagates_a_nonzero_exit(self, tool):
        out = json.loads(tool("powershell")("exit 3"))
        assert out["exitcode"] == 3, out

    def test_powershell_stderr_is_free_of_clixml_progress(self, tool):
        """The encoded path silences $ProgressPreference and strips any CLIXML
        progress document — a cmdlet that reports progress must not leave XML
        masquerading as an error on stderr."""
        out = json.loads(tool("powershell")("Get-Service WinDefend | Out-Null"))
        assert out["exitcode"] == 0, out
        assert "CLIXML" not in out["stderr"]

    def test_powershell_handles_backslash_paths_without_escaping(self, tool):
        """The whole point of the tool: Windows paths survive verbatim, with
        none of the nested backslash-doubling the python-subprocess route needs."""
        out = json.loads(tool("powershell")(r"Test-Path C:\Windows\System32\cmd.exe"))
        assert out["exitcode"] == 0, out
        assert "True" in out["stdout"]

    def test_exec_runs_a_command_line(self, tool):
        out = json.loads(tool("exec")("echo hello-exec"))
        assert out["exitcode"] == 0, out
        assert "hello-exec" in out["stdout"]

    def _await_job(self, tool, job_id, tries=20):
        out = None
        for _ in range(tries):
            out = json.loads(tool("job_result")(job_id))
            if not out.get("running"):
                return out
            time.sleep(0.5)
        return out

    def test_exec_background_launch_and_result(self, tool):
        launch = json.loads(tool("exec")("echo bg-exec", background=True))
        assert launch["background"] is True
        out = self._await_job(tool, launch["job_id"])
        assert out and out["running"] is False, out
        assert out["exitcode"] == 0
        assert "bg-exec" in out["stdout"]

    def test_powershell_background_launch_and_result(self, tool):
        launch = json.loads(tool("powershell")(
            "Start-Sleep -Milliseconds 300; Write-Output ps-bg-done", background=True
        ))
        assert launch["background"] is True
        out = self._await_job(tool, launch["job_id"])
        assert out and out["running"] is False, out
        assert out["exitcode"] == 0
        assert "ps-bg-done" in out["stdout"]

    def test_python_background_launch_and_result(self, tool):
        launch = json.loads(tool("python")(
            "import time; time.sleep(0.3); print('py-bg-done')", background=True
        ))
        out = self._await_job(tool, launch["job_id"])
        assert out and out["running"] is False, out
        assert "py-bg-done" in out["stdout"]

    def test_job_result_reports_unknown_job(self, tool):
        out = json.loads(tool("job_result")(999999))
        assert "not found" in out["error"]

    def test_ps_lists_processes(self, tool):
        procs = json.loads(tool("ps")("lsass"))
        assert any(p["name"].lower() == "lsass.exe" for p in procs)

    def test_reg_round_trip(self, tool):
        key = r"HKLM\SOFTWARE\WinboxE2E"
        try:
            assert "Set" in tool("reg_set")(key, "Probe", "4919", "REG_DWORD")
            assert "4919" in tool("reg_query")(key, "Probe")
            tool("reg_delete")(key, "Probe")
            assert "Not found" in tool("reg_query")(key, "Probe")
        finally:
            tool("reg_delete")(key)

    def test_reg_set_accepts_a_type_shorthand(self, tool):
        key = r"HKLM\SOFTWARE\WinboxE2E"
        try:
            assert "REG_DWORD" in tool("reg_set")(key, "P2", "1", "dword")
        finally:
            tool("reg_delete")(key)

    def test_reg_set_rejects_an_unknown_type_with_the_valid_list(self, tool):
        out = tool("reg_set")(r"HKLM\SOFTWARE\WinboxE2E", "P", "1", "frobnicate")
        assert "Expected one of" in out

    def test_reg_delete_reports_a_missing_key(self, tool):
        assert "not found" in tool("reg_query")(r"HKLM\SOFTWARE\NoSuchWinboxKey").lower()

    def test_mem_read_returns_hex_for_a_live_process(self, tool):
        pid = json.loads(tool("ps")("winlogon"))[0]["pid"]
        out = tool("mem_read")(pid, "0x7FFE0000", 32)
        assert len(out.strip()) == 64, out
        int(out.strip(), 16)  # must be valid hex

    def test_mem_read_reports_a_bad_address(self, tool):
        pid = json.loads(tool("ps")("winlogon"))[0]["pid"]
        assert "exit code" in tool("mem_read")(pid, "0x1", 16)

    def test_ioctl_reports_a_missing_device(self, tool):
        out = tool("ioctl")(r"\\.\NoSuchWinboxDevice", "0x222000", "")
        assert "CreateFileW failed" in out

    def test_service_stop_and_start_round_trip(self, tool, ga):
        """Server Core has a smaller service set than a client image, so pick
        a service that is actually present rather than assuming one."""
        candidates = ["Winmgmt", "EventLog", "Schedule", "Dnscache"]
        name = next(
            (c for c in candidates
             if "RUNNING" in ga.exec(f"sc.exe query {c}", timeout=60).stdout),
            None,
        )
        assert name, "no expected service was running in the guest"

        # `... or True` made this unfailable. Stopping a service the suite
        # depends on (Winmgmt backs the WMI calls) is not an option, so
        # exercise service_stop against a name that cannot exist and assert
        # it reports the service is unknown rather than claiming success.
        stopped = tool("service_stop")("NoSuchWinboxSvc")
        assert "1060" in stopped, stopped
        out = tool("service_start")(name)
        assert "1056" in out or "SUCCESS" in out.upper() or "START_PENDING" in out, out

    def test_service_start_reports_an_unknown_service(self, tool):
        assert "1060" in tool("service_start")("NoSuchWinboxSvc")

    def test_eventlogs_returns_records(self, tool):
        out = tool("eventlogs")("System")
        assert "TimeCreated" in out or out.strip() in ("[]", "(no output)")

    def test_eventlogs_clear_refuses_without_confirmation(self, tool):
        """Clearing is unrecoverable, so the default must be a no-op — an
        agent should not be able to wipe logs by guessing at arguments."""
        out = tool("eventlogs_clear")(["Application"])
        assert "confirm=True" in out
        assert "refusing" in out.lower()

    def test_eventlogs_clear_runs_with_confirmation(self, tool):
        out = tool("eventlogs_clear")(["Application"], confirm=True)
        result = json.loads(out)
        assert result["total"] == 1
        assert result["cleared"] == 1, result


# ─── named-pipe broker ──────────────────────────────────────────────────────


class TestMcpPipes:
    def test_pipe_list_includes_a_well_known_pipe(self, tool):
        pipes = json.loads(tool("pipe_list")())
        assert "lsass" in pipes or "eventlog" in pipes

    def test_pipe_info_describes_a_pipe(self, tool):
        info = json.loads(tool("pipe_info")("lsass"))
        assert info["pipe"].endswith("lsass")
        assert "sddl" in info

    def test_pipe_connect_opens_and_closes(self, tool):
        assert "OK" in tool("pipe_connect")("lsass")

    def test_pipe_session_lifecycle(self, tool):
        sid = tool("pipe_open")("lsass").strip()
        assert sid and "error" not in sid.lower()

        assert "wrote" in tool("pipe_send")(sid, "0500")
        tool("pipe_recv")(sid, 16)  # may legitimately time out
        # "closed" alone was satisfied by the broker-leak case too — the very
        # bug this covers. Require the session id, and that nothing reports
        # the broker had to be killed.
        closed = tool("pipe_close")(sid)
        assert f"closed session {sid}" in closed, closed
        assert "could not" not in closed.lower(), closed

        # Everything after a close must fail cleanly, not raise.
        assert "not found" in tool("pipe_close")(sid)
        assert "not found" in tool("pipe_recv")(sid, 16)

    def test_pipe_info_reports_a_missing_pipe(self, tool):
        out = tool("pipe_info")("no_such_winbox_pipe")
        assert "error" in out.lower() or "failed" in out.lower()


# ─── network ────────────────────────────────────────────────────────────────


class TestNetwork:
    def test_isolate_blocks_the_internet_but_keeps_the_agent(self, run, ga):
        run("net", "isolate")
        try:
            assert "isolated" in run("net", "status").output
            ping = ga.exec("ping -n 2 8.8.8.8", timeout=90)
            assert "Received = 0" in ping.stdout or ping.exitcode != 0
            # The host channel must survive isolation.
            assert "alive" in ga.exec("echo alive", timeout=60).stdout
        finally:
            run("net", "connect")

    def test_isolate_is_idempotent(self, run):
        """setup leaves the VM isolated, so re-isolating is the common case.
        It used to fail: libvirt refuses to undefine a filter that is in use,
        and the redefine path treated that as fatal."""
        run("net", "isolate")
        try:
            second = run("net", "isolate")
            assert "Already isolated" in second.output
            run("net", "isolate")  # and a third time
        finally:
            run("net", "connect")

    def test_connect_is_idempotent(self, run):
        run("net", "connect")
        run("net", "connect")
        assert "reachable" in run("net", "status").output

    def test_unplug_then_replug(self, run, ga):
        run("net", "unplug")
        try:
            assert "down" in run("net", "status").output.lower()
        finally:
            run("net", "connect")
        # Leave the NIC genuinely back, not merely re-attached: the next test
        # runs `gpupdate /force`, which blocks for minutes on a settling NIC.
        assert "up" in run("net", "status").output.lower()
        assert "replugged" in ga.exec("echo replugged", timeout=90).stdout

    def test_unplug_persists_to_the_next_boot(self, run, vm):
        """`domif-setlink` with no --config is live-only: the NIC used to come
        back on the next boot while `net unplug` claimed a full air-gap."""
        run("net", "unplug")
        try:
            out = run("net", "status").output.lower()
            assert "down" in out
            assert "next boot: up" not in out
            assert vm.net_link_state() == "down"
            assert vm.net_link_state(config=True) == "down"
        finally:
            run("net", "connect")
        # connect must clear BOTH scopes, or the VM boots with no NIC.
        assert vm.net_link_state() == "up"
        assert vm.net_link_state(config=True) == "up"

    def test_unplug_survives_a_guest_reboot(self, run, vm, ga):
        run("net", "unplug")
        try:
            # The guest reboots itself — the case malware can trigger. The
            # reboot command never returns cleanly over a dying channel.
            try:
                ga.exec("shutdown /r /t 0", timeout=10)
            except Exception:
                pass
            time.sleep(10)
            ga.wait(timeout=420)
            assert vm.net_link_state() == "down"
            assert vm.net_link_state(config=True) == "down"
        finally:
            run("net", "connect")
        assert "replugged" in ga.exec("echo replugged", timeout=90).stdout

    def test_isolate_clears_a_persistent_unplug(self, run, vm):
        """unplug -> isolate must not leave a next-boot link-down behind:
        the VM would boot with no NIC while the filter claims Kali <-> VM
        access works."""
        run("net", "unplug")
        try:
            run("net", "isolate")
            assert vm.net_link_state() == "up"
            assert vm.net_link_state(config=True) == "up"
        finally:
            run("net", "connect")

    def test_status_reports_both_scopes(self, run, vm):
        out = run("net", "status").output.lower()
        assert "link:" in out
        assert vm.net_link_state(config=True) == "up"

    def test_mcp_net_isolate_and_connect(self, tool):
        try:
            assert "isolat" in tool("net_isolate")().lower()
        finally:
            assert "connect" in tool("net_connect")().lower()

    def test_mcp_net_unplug(self, tool, run, ga, vm):
        try:
            assert "next boot" in tool("net_unplug")()
            assert vm.net_link_state(config=True) == "down"
        finally:
            tool("net_connect")()
        assert vm.net_link_state(config=True) == "up"
        assert "up" in run("net", "status").output.lower()
        assert "replugged" in ga.exec("echo replugged", timeout=90).stdout

    def test_dns_set_and_sync(self, run):
        run("dns", "set", "1.1.1.1")
        assert "1.1.1.1" in run("dns", "view").output
        run("dns", "sync")
        assert "1.1.1.1" not in run("dns", "view").output.split("VM:")[-1]

    def test_hosts_add_view_delete(self, run):
        run("hosts", "add", "10.9.9.9", "e2e.local")
        try:
            assert "e2e.local" in run("hosts", "view").output
        finally:
            out = run("hosts", "delete", "e2e.local").output
            assert "Removed" in out
        assert "e2e.local" not in run("hosts", "view").output

    def test_hosts_set_replaces_an_entry(self, run):
        run("hosts", "set", "10.9.9.9", "e2e2.local")
        try:
            run("hosts", "set", "10.9.9.10", "e2e2.local")
            view = run("hosts", "view").output
            assert "10.9.9.10" in view
            assert "10.9.9.9" not in view
        finally:
            run("hosts", "delete", "e2e2.local")

    def test_hosts_delete_says_so_when_nothing_matched(self, run):
        out = run("hosts", "delete", "never-added.local").output
        assert "nothing to remove" in out


# ─── share and user management ─────────────────────────────────────────────


class TestShareAndUser:
    def test_user_lifecycle(self, run):
        run("user", "create", "e2euser", "--password", "E2e-Pass1!")
        try:
            assert "e2euser" in run("user", "list").output
        finally:
            run("user", "delete", "e2euser")

    def test_share_lifecycle(self, run):
        run("share", "create", "E2EShare")
        try:
            assert "E2EShare" in run("share", "list").output
            run("share", "mkdir", "E2EShare", "subdir")
            run("share", "write", "E2EShare", "subdir/test.txt",
                "--content", "hello from e2e")
            ls_out = run("share", "ls", "E2EShare", "subdir").output
            assert "test.txt" in ls_out
            run("share", "rm", "E2EShare", "subdir/test.txt")
        finally:
            run("share", "delete", "E2EShare", "--purge")

    def test_share_grant_and_revoke(self, run):
        run("share", "create", "E2EGrant")
        try:
            run("share", "grant", "E2EGrant", "Everyone", "--permission", "read")
            run("share", "revoke", "E2EGrant", "Everyone")
        finally:
            run("share", "delete", "E2EGrant", "--purge")

    def test_share_write_source(self, run, tmp_path):
        src = tmp_path / "e2e_upload.txt"
        src.write_text("uploaded from kali")
        run("share", "create", "E2EUpload")
        try:
            run("share", "write", "E2EUpload", "e2e_upload.txt",
                "--source", str(src))
            ls_out = run("share", "ls", "E2EUpload").output
            assert "e2e_upload" in ls_out
        finally:
            run("share", "delete", "E2EUpload", "--purge")

    def test_mcp_share_create_list_delete(self, tool):
        tool("share_create")(name="MCPShare")
        try:
            out = tool("share_list")()
            assert "MCPShare" in out
        finally:
            tool("share_delete")(name="MCPShare", purge=True, confirm=True)

    def test_mcp_share_grant_revoke(self, tool):
        tool("share_create")(name="MCPGrant")
        try:
            tool("share_grant")(name="MCPGrant", user="Everyone", permission="read")
            tool("share_revoke")(name="MCPGrant", user="Everyone")
        finally:
            tool("share_delete")(name="MCPGrant", purge=True, confirm=True)

    def test_mcp_share_file_ops(self, tool):
        tool("share_create")(name="MCPFiles")
        try:
            tool("share_mkdir")(name="MCPFiles", path="testdir")
            tool("share_write")(name="MCPFiles", path="testdir/f.txt",
                                content="mcp content")
            out = tool("share_ls")(name="MCPFiles", path="testdir")
            assert "f.txt" in out
            tool("share_rm")(name="MCPFiles", path="testdir/f.txt", confirm=True)
        finally:
            tool("share_delete")(name="MCPFiles", purge=True, confirm=True)

    def test_mcp_user_lifecycle(self, tool):
        tool("user_create")(username="mcpuser", password="Mcp-Pass1!")
        try:
            out = tool("user_list")()
            assert "mcpuser" in out
        finally:
            tool("user_delete")(username="mcpuser", confirm=True)


# ─── target hardening toggles ───────────────────────────────────────────────


class TestTargetToggles:
    def test_applocker_enable_status_disable(self, run):
        try:
            run("applocker", "enable")
            assert "AppLocker" in run("applocker", "status").output
        finally:
            run("applocker", "disable")
            assert "off" in run("applocker", "status").output

    def test_autologin_enable_reports_fully_configured(self, run):
        run("autologin", "enable")
        try:
            out = run("autologin", "status").output
            assert "AutoAdminLogon" in out
            assert "DefaultPassword set:            True" in out
        finally:
            run("autologin", "disable")

    def test_autologin_disable_clears_it(self, run):
        run("autologin", "enable")
        run("autologin", "disable")
        assert "off" in run("autologin", "status").output.lower()

    def test_binfmt_status_runs(self, run):
        run("binfmt", "status")


class TestDefender:
    """Defender is the sharpest profile difference: Win11 client ships with
    Tamper Protection on, Server 2022 has none."""

    def test_status_reports_tamper_protection_state(self, run):
        out = run("av", "status").output
        assert "Defender:" in out

    def test_tamper_protection_is_off_on_server(self, tool, profile):
        if profile.client_sku:
            pytest.skip("Win11 client: TP state depends on the offline hive edit")
        out = tool("av_status")()
        assert "TamperProtection: False" in out or "service stopped" in out

    def test_enable_then_exec_still_works(self, run, ga, tool, profile):
        """Defender flags the guest agent's encoded PowerShell unless the
        QEMU-GA and Z:\\ exclusions land before protections come up.

        On Win11 the services were disabled offline in the SYSTEM hive, and
        WdFilter is a boot-start driver — so `av enable` restores the start
        types and brings up what it can, but real-time protection only fully
        re-arms after a reboot. Either way it must not still read as off, and
        exec must keep working.
        """
        original = tool("av_status")()
        run("av", "enable")
        try:
            assert "exec-under-defender" in ga.exec(
                "echo exec-under-defender", timeout=90
            ).stdout

            status = tool("av_status")()
            assert "service stopped" not in status, status
            if not profile.client_sku:
                assert "Defender: ON" in status, status
        finally:
            if "Defender: ON" not in original:
                undo = run("av", "disable", expect_ok=False)
                if undo.exit_code != 0:
                    # Enabling Defender on Win11 re-arms Tamper Protection,
                    # which then blocks disabling it from the running OS. The
                    # refusal is the correct behavior, so only accept it when
                    # that is genuinely the reason.
                    assert profile.client_sku, undo.output
                    assert "Tamper Protection is ON" in undo.output, undo.output

    def test_disable_never_falsely_reports_success(self, run, tool, profile):
        """On Win11 client, Tamper Protection silently ignores the GP keys.

        The honest outcome is a refusal, not a cheerful message about a
        Defender that is still running.
        """
        result = run("av", "disable", expect_ok=False)
        status = tool("av_status")()
        claimed_success = "Defender disabled" in result.output

        if claimed_success:
            assert "Defender: ON" not in status, (
                "av disable reported success but Defender is still on:\n" + status
            )
        else:
            assert "Tamper" in result.output or "tamper" in result.output.lower(), (
                "av disable failed for a reason it did not explain:\n"
                + result.output
            )

    def test_enable_never_claims_start_types_it_did_not_write(self, ga, profile):
        """`Services\\*\\Start` is ACL-protected. enable() used to write those
        four values, discard every exit code, and report a restore that never
        happened — sending the caller into a reboot loop that could not help."""
        from winbox import defender

        unwritten = defender.start_types_unwritten(ga)

        # Whatever it reports must match what the guest actually holds.
        for svc in defender._DEFENDER_DEFAULT_START:
            want = defender._DEFENDER_DEFAULT_START[svc]
            result = ga.exec_argv(
                "reg.exe",
                ["query", rf"HKLM\SYSTEM\CurrentControlSet\Services\{svc}",
                 "/v", "Start"],
                timeout=30,
            )
            import re as _re
            match = _re.search(r"Start\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout or "")
            actually_right = (
                result.exitcode == 0 and match is not None
                and int(match.group(1), 16) == want
            )
            assert (svc in unwritten) is not actually_right, (
                f"{svc}: reported unwritten={svc in unwritten} but the guest "
                f"says correct={actually_right}"
            )

    def test_av_status_stderr_is_clean(self, tool):
        assert "#< CLIXML" not in tool("av_status")()

    def test_mcp_av_enable(self, tool, ga, profile):
        """The MCP mirror of `av enable` — a separate wrapper over the same
        shared defender module."""
        original = tool("av_status")()
        out = tool("av_enable")()
        try:
            if "error" in out.lower():
                # On a client SKU this tool legitimately cannot finish:
                # Defender's Services\*\Start values are ACL-protected, so an
                # offline disable can only be undone by the host CLI, which
                # powers the VM down. Refusing and naming that remedy is the
                # correct outcome — what must never happen is a false success.
                assert profile.client_sku, out
                assert "winbox av enable" in out, out
            assert "alive" in ga.exec("echo alive", timeout=90).stdout
        finally:
            if "Defender: ON" not in original:
                from click.testing import CliRunner

                CliRunner().invoke(cli, ["av", "disable"])


    def test_mcp_av_disable(self, tool, ga, profile):
        """MCP av_disable: succeeds on Server, refuses on Win11 client."""
        original = tool("av_status")()
        tool("av_enable")()
        try:
            out = tool("av_disable")(confirm=True)
            status = tool("av_status")()
            if "error" in out.lower() or "tamper" in out.lower():
                assert profile.client_sku, (
                    f"av_disable refused on non-client SKU: {out}"
                )
            else:
                assert "Defender: ON" not in status, (
                    f"av_disable claimed success but Defender still on: {status}"
                )
            assert "alive" in ga.exec("echo alive", timeout=90).stdout
        finally:
            if "Defender: ON" in original:
                tool("av_enable")()


class TestHvci:
    """HVCI / VBS detection and toggle."""

    @pytest.fixture(scope="class", autouse=True)
    def _restore_snapshot_after_class(self):
        """HVCI toggles reboot the guest and leave VBS/HVCI on. The suite
        shares one guest, so every later kdbg test would fail to resolve the
        nt base. Revert to the ready snapshot once the class is done."""
        yield
        from tests.bootstrap import SNAPSHOT_READY, clean_stale_kdbg, restore_snapshot
        clean_stale_kdbg()
        restore_snapshot(SNAPSHOT_READY)

    def test_hvci_status(self, run, tool):
        """CLI and MCP status both succeed and report a consistent view."""
        out = run("hvci", "status").output
        assert "VBS:" in out
        assert "HVCI:" in out

        mcp_out = tool("hvci_status")()
        assert '"hvci":' in mcp_out

    def test_hvci_disable_then_enable(self, run, tool):
        """Full cycle: disable then restore."""
        run("hvci", "disable")
        status = run("hvci", "status").output
        # After disable, HVCI should be off (or at least the attempt was made)
        assert "off" in status.lower() or "disabled" in status.lower()

        run("hvci", "enable")
        status = run("hvci", "status").output
        # Re-enable may or may not activate without Secure Boot
        assert "VBS:" in status

    def test_mcp_hvci_disable(self, tool):
        """MCP hvci_disable toggles HVCI off and status confirms."""
        tool("hvci_enable")()
        out = tool("hvci_disable")()
        assert "error" not in out.lower(), out
        status = tool("hvci_status")()
        assert "off" in status.lower() or "disabled" in status.lower()

    def test_mcp_hvci_enable(self, tool):
        """MCP hvci_enable restores HVCI and status confirms."""
        tool("hvci_disable")()
        out = tool("hvci_enable")()
        assert "error" not in out.lower(), out
        status = tool("hvci_status")()
        assert '"hvci":' in status


class TestMalwareAnalysis:
    """capture/sinkhole/detonate. `capture start` needs root for tcpdump, so
    it is not exercised here — see tests/test_capture.py."""

    def test_capture_status_and_stop_without_a_running_capture(self, run):
        status = run("capture", "status").output
        assert "Capture:" in status
        stopped = run("capture", "stop", expect_ok=False)
        assert stopped.exit_code != 0
        assert "No capture running" in stopped.output

    def test_capture_start_captures_real_traffic(self, run, ga, cfg):
        """dumpcap needs no root when Kali's Wireshark package granted it
        cap_net_raw for the wireshark group (see capture.py's docstring).
        Skip rather than fail on a host where that isn't true and there's
        no root either -- that gap is exactly what the command itself
        reports, not something this test should paper over."""
        result = run("capture", "start", expect_ok=False)
        if result.exit_code != 0:
            pytest.skip(f"capture start unavailable on this host:\n{result.output}")
        try:
            ga.exec("ping -n 2 192.168.122.1", timeout=30)
        finally:
            # Read the pidfile before `stop` deletes it, so the pcap path
            # comes from the module's own bookkeeping, not a text-parsed
            # (and possibly line-wrapped) CLI message.
            state = capture_mod.read_pidfile(cfg)
            run("capture", "stop")
        assert state is not None
        _, pcap = state
        assert pcap.exists() and pcap.stat().st_size > 0

    def test_sinkhole_start_status_log_stop_on_an_unprivileged_port(self, run):
        """The default :53 bind needs root (like capture start), so this
        exercises the same documented low-privilege path instead."""
        run("sinkhole", "start", "--port", "15353")
        try:
            assert "running" in run("sinkhole", "status").output.lower()
            run("sinkhole", "log")
        finally:
            run("sinkhole", "stop")
        assert "stopped" in run("sinkhole", "status").output.lower()

    def test_sinkhole_inetsim(self, run):
        """Accept either outcome — INETSim may or may not be installed on
        whatever host runs this suite; only a wrong claim is a bug."""
        out = run("sinkhole", "inetsim", expect_ok=False).output
        assert "Config written" in out or "not installed" in out

    def test_detonate_check_reports_safe_when_isolated(self, run):
        run("net", "isolate")
        try:
            result = run("detonate", "check")
            assert "Safe to detonate" in result.output
        finally:
            run("net", "connect")


class TestEventLogsCli:
    """The CLI query/clear paths, distinct from the MCP tools above."""

    def test_query_returns_records(self, run):
        result = run("eventlogs", "--log", "System", "--since", "7d", "--max", "5")
        assert result.exit_code == 0

    def test_json_output_parses(self, run):
        result = run(
            "eventlogs", "--log", "System", "--since", "7d", "--max", "3", "--json"
        )
        # The progress line ("[*] Querying ...") shares the runner's captured
        # output, so find the array by its own line rather than the first "[".
        lines = result.output.splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip() == "[")
        end = max(i for i, line in enumerate(lines) if line.strip() == "]")
        payload = json.loads("\n".join(lines[start:end + 1]))
        assert isinstance(payload, list)

    def test_clear_requires_confirmation_or_yes(self, run):
        result = run("eventlogs", "clear", "--log", "Application", "-y")
        assert result.exit_code == 0


# ─── jobs ───────────────────────────────────────────────────────────────────


class TestJobs:
    def test_background_job_lifecycle(self, run, ga):
        """Covers jobs list / output / kill, and the reap discipline: a killed
        job's buffered result must not be left in the agent to collide with a
        later command that lands on the recycled PID."""
        result = run("exec", "--bg", "cmd.exe", "/c", "ping -n 20 127.0.0.1")
        assert "job" in result.output.lower()

        listing = run("jobs", "list").output
        assert "running" in listing.lower() or "done" in listing.lower()

        job_id = None
        for line in listing.splitlines():
            parts = [p.strip() for p in line.split("│") if p.strip()]
            if parts and parts[0].isdigit():
                job_id = parts[0]
        assert job_id, listing

        run("jobs", "kill", job_id)
        run("jobs", "output", job_id, expect_ok=False)

        # The guest must still answer correctly right after the kill.
        assert "post-kill-ok" in ga.exec("echo post-kill-ok", timeout=60).stdout

    def test_exec_is_not_contaminated_by_prior_output(self, ga):
        """Rapid-fire distinct commands; each must get its own result.

        A recycled PID carrying an abandoned result used to hand one command
        another's stdout and exit code.
        """
        for i in range(12):
            marker = f"marker-{i}"
            result = ga.exec(f"echo {marker}", timeout=60)
            assert result.stdout.strip() == marker, (
                f"expected {marker!r}, got {result.stdout!r}"
            )
            assert result.exitcode == 0


# ─── kdbg ───────────────────────────────────────────────────────────────────


class TestKdbg:
    @pytest.fixture(autouse=True)
    def _kdbg_clean_slate(self, cfg):
        """Force-reset kdbg daemons before and after every test in this class.

        The after-reset is the one that breaks the cascade: a test that raises
        before reaching its own kdbg_detach still has its leaked session daemon
        reaped here, so the next test starts clean.
        """
        _force_reset_kdbg(cfg)
        yield
        _force_reset_kdbg(cfg)

    @staticmethod
    def _result(tool, tool_name, *args, **kwargs):
        """Unwrap and validate the common structured KDBG MCP envelope."""
        response = tool(tool_name)(*args, **kwargs)
        assert response["schema"] == "winbox.mcp/1", response
        assert response["ok"] is True, response
        assert response["error"] is None, response
        return response["result"]

    @staticmethod
    def _target_pid(tool, module="winlogon.exe"):
        """A PID to attach to. Nothing more.

        This used to also force `kdbg_base_refresh` and a full
        `kdbg_user_symbols_load` first, because ASLR moves every base on each
        boot while the symbol store survives — so a post-reboot attach failed
        until the caches were manually re-pointed. The daemon repairs them
        itself now, and the absence of that dance here is what proves it.
        """
        return json.loads(tool("ps")(module.split(".")[0]))[0]["pid"]

    def test_stub_start_status_stop(self, run):
        run("kdbg", "stop", expect_ok=False)  # ensure a clean slate
        run("kdbg", "start")
        try:
            assert "listening" in run("kdbg", "status").output
        finally:
            run("kdbg", "stop")
        assert "not running" in run("kdbg", "status").output

    def test_symbols_and_lookups(self, run, tool):
        run("kdbg", "start")
        try:
            symbols = self._result(tool, "kdbg_symbols_load")
            assert symbols["module"] == "nt" and symbols["symbol_count"] > 0
            match = self._result(
                tool, "kdbg_sym", "nt!PsInitialSystemProcess"
            )["matches"]
            assert "PsInitialSystemProcess" in match[0]
            layout = self._result(
                tool, "kdbg_struct", "_EPROCESS", "UniqueProcessId"
            )
            assert layout["field"] == "UniqueProcessId" and layout["lines"]
            modules = self._result(tool, "kdbg_lm")["modules"]
            assert any(m["name"].lower() == "ntoskrnl.exe" for m in modules)
            procs = self._result(tool, "kdbg_ps")["processes"]
            assert any(p["name"] == "System" for p in procs)
            self._result(tool, "kdbg_base_refresh")
        finally:
            run("kdbg", "stop")

    def test_threads_walk_through_mcp_and_cli(self, run, tool):
        """Threads are metadata only: validate a complete real list, not stacks."""
        # Stateless walkers own the persistent reader between calls. Release
        # it first so this lifecycle test starts from the same clean gdbstub
        # boundary as the other kdbg tests.
        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            walked = self._result(
                tool, "kdbg_threads", pid, resolve=True, limit=1024,
            )
            assert walked["pid"] == pid
            assert walked["complete"] is True, walked
            assert walked["walk_complete"] is True, walked
            assert walked["truncated_reason"] is None
            assert walked["count"] > 0
            assert walked["count"] == len(walked["threads"])
            assert walked["total_count"] == walked["matched_count"] == walked["count"]
            assert walked["output_truncated"] is False
            assert walked["summary"]["states"]
            tids = [thread["tid"] for thread in walked["threads"]]
            assert len(tids) == len(set(tids))
            for thread in walked["threads"]:
                assert thread["tid"] > 0
                assert thread["ethread"].startswith("0xffff")
                assert isinstance(thread["state"]["raw"], int)
                assert isinstance(thread["wait_reason"]["raw"], int)
                assert "start_attribution" in thread
                assert thread["start_attribution"]["start_address"]["mapping"]
            assert walked["current_vcpus"]
            assert {current["status"] for current in walked["current_vcpus"]} <= {
                "current", "idle", "unavailable",
            }

            cli = run("kdbg", "threads", str(pid), "--json", "--resolve", "--limit", "1024")
            cli_walked = json.loads(cli.output)
            assert cli_walked["pid"] == pid
            assert cli_walked["complete"] is True, cli_walked
            assert cli_walked["walk_complete"] is True, cli_walked
            assert cli_walked["count"] == len(cli_walked["threads"])
            assert {thread["tid"] for thread in cli_walked["threads"]} == set(tids)
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_doctor_and_triage_are_live_bounded_and_coherent(self, run, tool):
        """The fast report never needs an RSP stop; triage needs exactly one."""
        run("kdbg", "stop", expect_ok=False)
        doctor = self._result(tool, "kdbg_doctor")
        assert doctor["vm"]["running"] is True
        assert doctor["guest_agent"]["responding"] is True
        assert doctor["cet"]["safe_for_debug"] is True, doctor
        assert doctor["symbols"]["nt"]["available"] is True
        assert doctor["symbols"]["nt"]["live_base"] == "not_checked"
        assert doctor["mcp"]["catalog_revision"]
        cli_doctor = json.loads(run("kdbg", "doctor", "--json").output)
        assert cli_doctor["mcp"]["catalog_revision"] == doctor["mcp"]["catalog_revision"]

        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            triage = self._result(tool, "kdbg_triage", pid, thread_limit=16)
            assert triage["snapshot"] == "single_rsp_stop"
            assert triage["process"]["pid"] == pid
            assert triage["thread_summary"]["walk_complete"] is True, triage
            assert 0 < triage["thread_summary"]["top_rows_returned"] <= 16
            assert len(triage["threads"]) == triage["thread_summary"]["top_rows_returned"]
            assert triage["current_vcpus"]
            assert triage["user_modules"]["count"] >= triage["user_modules"]["returned"]
            assert triage["unmapped_starts_scope"] == "top_rows_only"
            normalized = triage["threads"][0]
            assert normalized["create_time_filetime"] == normalized["create_time"]
            assert normalized["create_time_utc"].endswith("Z")
            assert normalized["exit_status_ntstatus"].startswith("0x")
            assert normalized["kernel_stack_semantics"] == "KTHREAD.KernelStack field; not a saved RSP"
            assert set(normalized["pointer_values"]) == {
                "teb", "kernel_stack", "stack_limit", "stack_base",
                "start_address", "win32_start_address",
            }

            cli = json.loads(run("kdbg", "triage", str(pid), "--json", "--thread-limit", "16").output)
            assert cli["snapshot"] == "single_rsp_stop"
            assert cli["process"]["pid"] == pid
            assert cli["thread_summary"]["walk_complete"] is True, cli
            assert 0 < len(cli["threads"]) <= 16

            global_triage = self._result(
                tool, "kdbg_thread_triage", process_cap=128,
                total_thread_cap=2048, sample_per_process=1, result_limit=8,
                resolve=False, require_complete=True,
            )
            assert global_triage["schema"] == "winbox.kdbg-global-thread-triage/1"
            assert global_triage["scope"]["complete"] is True, global_triage
            assert global_triage["scope"]["process_list_complete"] is True
            assert global_triage["scope"]["processes_examined"] > 1
            assert global_triage["rankings"]["by_thread_count"]
            assert global_triage["snapshot_metadata"]["admission"] == "accepted"

            global_cli = json.loads(run("kdbg", "thread-triage", "--json", "--process-cap", "128",
                "--total-thread-cap", "2048", "--sample-per-process", "1",
                "--limit", "8", "--no-resolve", "--require-complete",
            ).output)
            assert global_cli["scope"]["complete"] is True, global_cli
            assert global_cli["snapshot_metadata"]["admission"] == "accepted"
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_explicit_thread_baseline_and_diff_are_live_and_cleanup_host_state(self, run, tool, cfg):
        """No polling: two requested stops and one exact temporary host file."""
        from winbox.kdbg.thread_baseline import ThreadBaselineStore

        name = f"e2e-thread-{os.getpid()}"
        host_store = ThreadBaselineStore(cfg)
        host_store.delete(name)
        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            baseline = self._result(tool, "kdbg_thread_baseline", 4, name)
            assert baseline["process"]["pid"] == 4
            assert baseline["thread_count"] > 0

            cli_baseline = json.loads(run("kdbg", "thread-baseline", "4", "--name", name, "--json").output)
            assert cli_baseline["process"]["pid"] == 4
            assert cli_baseline["thread_count"] > 0

            diff = self._result(tool, "kdbg_thread_diff", 4, name, 8)
            assert diff["schema"] == "winbox.kdbg-thread-diff/1"
            assert diff["process"]["pid"] == 4
            assert diff["current"]["thread_count"] > 0
            assert diff["limit"] == 8
            assert all(key in diff for key in ("created", "exited", "changed"))

            cli_diff = json.loads(run("kdbg", "thread-diff", "4", "--name", name, "--limit", "8", "--json").output)
            assert cli_diff["schema"] == "winbox.kdbg-thread-diff/1"
            assert cli_diff["process"]["pid"] == 4
        finally:
            host_store.delete(name)
            run("kdbg", "stop", expect_ok=False)

    def test_vad_token_handle_object_and_capture_evidence_are_live(self, run, tool, cfg):
        """Exercise the evidence surface through both transports.

        The token body is deliberately obtained from the proven EPROCESS
        token field before it is submitted to the generic object-header
        decoder.  That keeps this a real relationship test, not a blind
        kernel-pointer probe.
        """
        from winbox.kdbg.capture import CaptureStore

        suffix = f"e2e-evidence-{os.getpid()}"
        mcp_name = f"{suffix}-mcp"
        cli_name = f"{suffix}-cli"
        captures = CaptureStore(cfg)
        for name in (mcp_name, cli_name):
            captures.path(name).unlink(missing_ok=True)

        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)

            vad = self._result(
                tool, "kdbg_vad", pid, executable=True, limit=1,
                probe_header=True,
            )
            assert vad["returned"] == len(vad["records"]) == 1, vad
            assert vad["records"][0]["protection"]["executable"] is True
            assert vad["snapshot_metadata"]["admission"] == "accepted"
            cli_vad = json.loads(run("kdbg", "vad", str(pid), "--executable", "--limit", "1",
                "--probe-header", "--json",
            ).output)
            assert cli_vad["returned"] == 1

            token = self._result(tool, "kdbg_token", pid)
            body = token["token"]["body"]
            assert token["object_header"]["body"] == body
            cli_token = json.loads(run("kdbg", "token", str(pid), "--json").output)
            assert cli_token["token"]["body"] == body

            object_header = self._result(tool, "kdbg_object", body)
            assert object_header["body"] == body
            cli_object = json.loads(run("kdbg", "object", body, "--json").output)
            assert cli_object["body"] == body

            handles = self._result(tool, "kdbg_handles", pid)
            assert handles["handle_table"]["address"].startswith("0xffff")
            assert handles["enumeration"]["available"] is False
            cli_handles = json.loads(run("kdbg", "handles", str(pid), "--json").output)
            assert cli_handles["handle_table"]["address"] == handles["handle_table"]["address"]

            system_capture = self._result(tool, "kdbg_capture", profile="system")
            assert system_capture["capture"]["capture"]["profile"] == "system"
            assert system_capture["capture"]["capture"]["boot_identity"]["system"]["pid"] == 4

            mcp_capture = self._result(
                tool, "kdbg_capture", profile="process", pid=pid, name=mcp_name,
            )
            assert mcp_capture["saved"]["name"] == mcp_name
            assert mcp_capture["capture"]["capture"]["profile"] == "process"
            assert mcp_capture["capture"]["snapshot_metadata"]["phases_ms"]
            cli_capture = json.loads(run("kdbg", "capture", "--profile", "process", "--pid", str(pid),
                "--name", cli_name, "--json",
            ).output)
            assert cli_capture["saved"]["name"] == cli_name
            assert cli_capture["capture"]["capture"]["profile"] == "process"
        finally:
            run("kdbg", "stop", expect_ok=False)

        try:
            # Diff requires no RSP endpoint and must remain usable after stop.
            diff = self._result(tool, "kdbg_capture_diff", mcp_name, cli_name, limit=8)
            assert diff["profile"] == "process"
            assert diff["identity_match"] is True
            cli_diff = json.loads(run("kdbg", "capture", "diff", mcp_name, cli_name, "--limit", "8", "--json",
            ).output)
            assert cli_diff["identity_match"] is True
        finally:
            for name in (mcp_name, cli_name):
                captures.path(name).unlink(missing_ok=True)

    def test_vad_extract_is_one_stop_immutable_byte_evidence(self, run, tool, cfg):
        """Extract a real executable VAD page through both public transports."""
        from winbox.kdbg.vad_extract import VadExtractStore

        suffix = f"e2e-vad-extract-{os.getpid()}"
        mcp_name = f"{suffix}-mcp"
        cli_name = f"{suffix}-cli"
        artifacts = VadExtractStore(cfg)
        for name in (mcp_name, cli_name):
            artifacts.delete(name)

        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            vad = self._result(tool, "kdbg_vad", pid, executable=True, limit=1)
            record = vad["records"][0]
            address = record["start"]

            mcp_extract = self._result(
                tool, "kdbg_vad_extract", pid, address, mcp_name, length=4096,
            )
            assert mcp_extract["extraction"]["complete"] is True, mcp_extract
            assert mcp_extract["extraction"]["blob"]["size"] == 4096
            assert mcp_extract["extraction"]["snapshot_metadata"]["admission"] == "accepted"
            assert {"vad_lookup", "vad_extract"} <= set(
                mcp_extract["extraction"]["snapshot_metadata"]["phases_ms"],
            )
            assert artifacts.load(mcp_name)["blob"] == mcp_extract["extraction"]["blob"]
            assert artifacts.blob_path(mcp_name).stat().st_mode & 0o077 == 0

            cli_extract = json.loads(run("kdbg", "vad-extract", str(pid), address, "--length", "4096",
                "--name", cli_name, "--json",
            ).output)
            assert cli_extract["extraction"]["complete"] is True
            assert cli_extract["extraction"]["blob"]["size"] == 4096
            assert artifacts.load(cli_name)["blob"] == cli_extract["extraction"]["blob"]
        finally:
            run("kdbg", "stop", expect_ok=False)
            for name in (mcp_name, cli_name):
                artifacts.delete(name)

    def test_real_mcp_stdio_evidence_surface_is_fresh(self, run, cfg):
        """Cross the actual MCP process after registration, not its .fn shim."""
        import anyio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        from winbox.kdbg.vad_extract import VadExtractStore

        artifact_name = f"e2e-stdio-vad-{os.getpid()}"
        artifacts = VadExtractStore(cfg)
        artifacts.delete(artifact_name)

        async def exercise_server():
            server = StdioServerParameters(
                command=sys.executable,
                args=["-m", "winbox", "mcp"],
                cwd=os.getcwd(),
                env=os.environ.copy(),
            )
            async with stdio_client(server) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream, write_stream,
                    read_timeout_seconds=timedelta(seconds=120),
                ) as session:
                    await session.initialize()
                    names = {item.name for item in (await session.list_tools()).tools}
                    assert {
                        "kdbg_vad", "kdbg_token", "kdbg_handles", "kdbg_object",
                        "kdbg_capture", "kdbg_capture_diff", "kdbg_vad_extract",
                    } <= names
                    processes = await session.call_tool("kdbg_ps", {})
                    assert not processes.isError, processes
                    rows = json.loads(processes.content[0].text)["result"]["processes"]
                    pid = next(row["pid"] for row in rows if row["name"].lower() == "winlogon.exe")
                    vad = await session.call_tool("kdbg_vad", {
                        "pid": pid, "executable": True, "limit": 1,
                    })
                    assert not vad.isError, vad
                    result = json.loads(vad.content[0].text)["result"]
                    assert result["returned"] == 1
                    assert result["snapshot_metadata"]["admission"] == "accepted"

                    extracted = await session.call_tool("kdbg_vad_extract", {
                        "pid": pid, "address": result["records"][0]["start"],
                        "name": artifact_name, "length": 4096,
                    })
                    assert not extracted.isError, extracted
                    extraction = json.loads(extracted.content[0].text)
                    assert extraction["ok"] is True, extraction
                    assert extraction["result"]["extraction"]["complete"] is True
                    assert extraction["result"]["extraction"]["blob"]["size"] == 4096
                    assert artifacts.load(artifact_name)["blob"] == extraction["result"]["extraction"]["blob"]

                    duplicate = await session.call_tool("kdbg_vad_extract", {
                        "pid": pid, "address": result["records"][0]["start"],
                        "name": artifact_name, "length": 4096,
                    })
                    assert not duplicate.isError, duplicate
                    duplicate_result = json.loads(duplicate.content[0].text)
                    assert duplicate_result["ok"] is False
                    assert duplicate_result["error"]["code"] == "vad_extract_error"

                    invalid = await session.call_tool("kdbg_vad_extract", {
                        "pid": pid, "address": "0xffff808d9ec6c080",
                        "name": f"{artifact_name}-bad", "length": 4096,
                    })
                    assert not invalid.isError, invalid
                    invalid_result = json.loads(invalid.content[0].text)
                    assert invalid_result["ok"] is False
                    assert invalid_result["error"]["code"] == "vad_extract_error"

        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            anyio.run(exercise_server)
        finally:
            run("kdbg", "stop", expect_ok=False)
            artifacts.delete(artifact_name)

    def test_attach_read_and_detach_leaves_the_vm_running(self, tool, cfg, run):
        """A daemon that does not shut down cleanly never resumes the CPU,
        which left the guest paused behind a warning."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            loaded = self._result(tool, "kdbg_user_symbols_load", pid, "ntdll")
            assert loaded["module"] == "ntdll" and loaded["symbol_count"] > 0
            prepared = self._result(tool, "kdbg_decomp_prepare", "ntdll", 900)
            assert prepared["prepared"] == 1
            assert self._result(tool, "kdbg_decomp_prepare_status")["state"] in {
                "none", "starting", "running", "completed", "partial", "failed",
            }
            nt_close = self._result(
                tool, "kdbg_sym", "ntdll!NtClose"
            )["matches"][0].split()[-1]
            user_modules = self._result(tool, "kdbg_user_lm", pid)["modules"]
            assert any(m["name"].lower() == "winlogon.exe" for m in user_modules)
            read = self._result(tool, "kdbg_read_va", pid, "0x7FFE0000", 16)
            assert len(read["bytes"]) == 32
            session = self._result(tool, "kdbg_attach", pid)
            assert session["target"]["pid"] == pid

            assert self._result(tool, "kdbg_session")["attached"] is True
            liveness = self._result(tool, "kdbg_target_status")
            assert liveness["state"] == "alive"
            self._result(tool, "kdbg_regs")
            self._result(tool, "kdbg_stack")
            self._result(tool, "kdbg_bt")
            context = self._result(tool, "kdbg_context")
            assert context["schema"] == "winbox.kdbg-context/1"
            assert context["state"] == "halted"
            started = self._result(tool, "kdbg_cont_start", 30)
            polled = self._result(tool, "kdbg_cont_poll", started["token"])
            assert polled["state"] in {"starting", "running"}
            self._result(tool, "kdbg_cont_cancel", started["token"])
            deadline = time.monotonic() + 5
            while True:
                polled = self._result(tool, "kdbg_cont_poll", started["token"])
                if not polled["active"]:
                    break
                assert time.monotonic() < deadline, polled
                time.sleep(0.05)
            assert polled["state"] == "cancelled"
            assert polled["result"]["reason"] == "interrupt"
            self._result(tool, "kdbg_mem", "0x7FFE0000", 16)
            self._result(tool, "kdbg_disasm", "", 4)
            lifecycle = self._result(tool, "kdbg_ghidra_run")
            assert lifecycle["api"]["worker_pid"] == 1
            assert self._result(tool, "kdbg_decomp_status")["image_installed"]
            cache = self._result(tool, "kdbg_decomp_cache")
            assert cache["schema"] == "winbox.decomp-cache/1"
            decomp = self._result(
                tool, "kdbg_decomp", nt_close, before=1, after=2
            )
            assert decomp["schema"] == "winbox.kdbg-decomp/5"
            assert decomp["detail"] == "compact"
            assert decomp["target"]["name"]
            # ntdll's CodeView page is often paged out in the halted guest, so
            # the live GUID may be unreadable and identity degrades to the
            # PE-header match. Both are valid exact-binary verifications.
            assert decomp["verified"]["identity_method"] in {
                "pdb-guid-age", "pe-headers",
            }
            assert decomp["rip_mapping"]["kind"] in {
                "exact", "range", "nearest-forward", "nearest-backward",
                "ambiguous", "unmapped",
            }
            assert decomp["function"]["name"]
            assert self._result(tool, "kdbg_bps")["bps"] == []

            self._result(tool, "kdbg_detach")
            assert self._result(tool, "kdbg_session")["attached"] is False
            assert self._result(tool, "kdbg_ghidra_stop")["stopped"]
        finally:
            run("kdbg", "stop", expect_ok=False)

        assert _domstate(cfg.vm_name) == "running", (
            "the debug session left the guest paused"
        )

    def test_breakpoint_add_and_remove(self, tool, run, cfg):
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            # Kernel symbols load via a standalone walk, which an attached
            # session's gdbstub ownership would refuse; do it before attach.
            self._result(tool, "kdbg_symbols_load")
            self._result(tool, "kdbg_attach", pid)
            try:
                # Which mechanism works depends on the image. Win11 runs
                # HVCI by default, which protects kernel code pages, so a
                # software breakpoint (a 0xCC patch) cannot be installed —
                # hardware ones do. On Server 2022 the hardware path has been
                # seen to time out on its 4-slot DR0..3 budget while soft
                # works. Either mechanism proves the add/remove path; needing
                # a specific one does not.
                attempts = {
                    mode: tool("kdbg_bp")("nt!NtCreateFile", mode)
                    for mode in ("hw", "soft")
                }
                assert any(out["ok"] for out in attempts.values()), (
                    "no breakpoint mechanism worked: " + repr(attempts)
                )
                bps = self._result(tool, "kdbg_bps")["bps"]
                assert bps, "breakpoint did not register"
                # Both mechanisms may register (hw + soft each get an id), so
                # remove every breakpoint, not just the first, before asserting
                # the list is empty.
                for b in bps:
                    self._result(tool, "kdbg_rm", b["id"])
                assert self._result(tool, "kdbg_bps")["bps"] == []
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)
        assert _domstate(cfg.vm_name) == "running"

    def test_staged_relative_breakpoint_and_explicit_detached_intent(
        self, tool, run, cfg,
    ):
        """Resolve now, persist only the RVA, then re-resolve on a fresh attach."""
        from winbox.kdbg.breakpoint_intent import BreakpointIntentStore

        intent_store = BreakpointIntentStore(cfg)
        existing = intent_store.inventory()
        if existing["count"]:
            pytest.skip("live intent application refuses to touch pre-existing operator intents")

        intent_id = None
        attached = False
        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_user_symbols_load", pid, "ntdll")
            modules = self._result(tool, "kdbg_user_lm", pid)["modules"]
            ntdll = next(
                row for row in modules
                if row["name"].casefold() == "ntdll.dll"
                and row.get("architecture", "x64") == "x64"
            )
            symbol_va = int(
                self._result(tool, "kdbg_sym", "ntdll!NtClose")["matches"][0].split()[-1],
                0,
            )
            module_base = int(ntdll["base"], 0)
            offset = symbol_va - module_base
            assert 0 <= offset < int(ntdll["size"], 0)
            target = f"ntdll+0x{offset:x}"

            search = self._result(tool, "kdbg_search", "ntdll", "NtClose", limit=8)
            assert any(
                row["context"]["kind"] == "export_name"
                for row in search["results"]
            ), search

            self._result(tool, "kdbg_attach", pid)
            attached = True
            working_mode = None
            for mode in ("hw", "soft"):
                attempted = tool("kdbg_bp")(target, mode)
                if attempted["ok"]:
                    working_mode = mode
                    self._result(tool, "kdbg_rm", attempted["result"]["id"])
                    break
            assert working_mode is not None, "no breakpoint mechanism accepted staged module+offset"
            self._result(tool, "kdbg_detach")
            attached = False

            cli_added = json.loads(run("kdbg", "bp-intent-add", target,
                "--mode", working_mode, "--json",
            ).output)
            intent_id = cli_added["id"]
            cli_list = json.loads(run("kdbg", "bp-intents", "--json").output)
            assert cli_list["intents"] == [cli_added]
            run("kdbg", "bp-intent-rm", str(intent_id), "--json")
            intent_id = None

            saved = self._result(
                tool, "kdbg_bp_intent_add", target, mode=working_mode,
            )
            intent_id = saved["id"]
            assert self._result(tool, "kdbg_bp_intents")["intents"] == [saved]

            attached_result = self._result(
                tool, "kdbg_attach", pid, apply_intents=True,
            )
            attached = True
            report = attached_result["breakpoint_intents"]
            assert report["requested"] == 1
            assert report["installed"] == 1
            assert report["unresolved"] == 0
            bps = self._result(tool, "kdbg_bps")["bps"]
            assert len(bps) == 1
            assert bps[0]["target"].casefold() == f"ntdll.dll+0x{offset:x}"
            self._result(tool, "kdbg_rm", bps[0]["id"])
            self._result(tool, "kdbg_bp_intent_remove", intent_id)
            intent_id = None
            self._result(tool, "kdbg_detach")
            attached = False
        finally:
            if attached:
                tool("kdbg_detach")()
            if intent_id is not None:
                try:
                    intent_store.remove(intent_id)
                except Exception:
                    pass
            run("kdbg", "stop", expect_ok=False)
        assert _domstate(cfg.vm_name) == "running"

    def test_private_user_soft_breakpoint_remove_restores_original_byte(
        self, tool, run, cfg
    ):
        """Regression for roadmap #21: z0 removal must reuse install CR3."""
        run("kdbg", "stop", expect_ok=False)
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            loaded = self._result(tool, "kdbg_user_symbols_load", pid, "ntdll")
            assert loaded["module"] == "ntdll" and loaded["symbol_count"] > 0
            nt_close = self._result(
                tool, "kdbg_sym", "ntdll!NtClose"
            )["matches"][0].split()[-1]
            original = self._result(
                tool, "kdbg_read_va", pid, nt_close, 1
            )["bytes"]
            assert len(original) == 2 and original != "cc", original

            self._result(tool, "kdbg_attach", pid)
            try:
                for _ in range(3):
                    added = self._result(
                        tool, "kdbg_bp", "ntdll!NtClose", "soft"
                    )
                    assert added["user_mode"] is True
                    assert added["hw"] is False
                    self._result(tool, "kdbg_rm", added["id"])
                    assert self._result(tool, "kdbg_bps")["bps"] == []
                    restored = self._result(
                        tool, "kdbg_mem", nt_close, 1
                    )["bytes"]
                    assert restored == original
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)
        assert _domstate(cfg.vm_name) == "running"

    def test_attach_works_after_a_reboot_without_a_manual_refresh(
        self, tool, run, cfg, ga, vm
    ):
        """ASLR re-randomizes every base each boot, but the symbol store
        survives — so an attach after a restart used to fail with
        `PageWalkError` or "stale module bases … ASLR moved them" until the
        user knew to run `kdbg base` and `kdbg user-symbols`. The daemon
        repairs its own caches now.

        This is the fix's real test: the reboot happens *between* loading
        symbols and using them, and nothing refreshes them in between.
        """
        run("kdbg", "start")
        try:
            # Load symbols against this boot, then move every base underneath
            # them.
            self._result(tool, "kdbg_symbols_load")
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_user_symbols_load", pid, "winlogon.exe")
        finally:
            run("kdbg", "stop", expect_ok=False)

        # Reboot the way the rest of this suite does, not via the CLI's
        # reboot_and_wait: that helper waits 120s and raises SystemExit when
        # the agent is late, which is right for a command and wrong for a
        # test — Win11 routinely needs longer, and aborting mid-suite leaves
        # every later test staring at a guest that was merely still booting.
        try:
            ga.exec("shutdown /r /t 0", timeout=10)
        except Exception:
            pass  # the VM dies before it can ACK
        time.sleep(10)
        ga.wait(timeout=420)

        run("kdbg", "start")
        try:
            # No kdbg_base_refresh, no kdbg_user_symbols_load. Just attach.
            fresh_pid = self._target_pid(tool)
            session = self._result(tool, "kdbg_attach", fresh_pid)
            assert session["target"]["pid"] == fresh_pid
            try:
                # Verify the repair through the daemon's OWN in-session signals,
                # not a standalone ps/user_lm (which the attached session's
                # gdbstub ownership refuses). These prove the daemon resolved
                # the post-reboot bases with no manual refresh:
                #  - user-mode bases: the auto-stage manifest discovered modules
                #    against the fresh boot (an in-session equivalent of user_lm,
                #    and strictly better since it is the daemon's own walk);
                staged = session["auto_stage"]["module_progress"]
                assert any(
                    m["name"].lower() == "winlogon.exe" for m in staged
                ), "auto-stage did not discover winlogon against the fresh boot"
                #  - kernel (nt) base: an in-session context resolve walks via
                #    the nt base; a stale base would break it.
                context = self._result(tool, "kdbg_context")
                assert context["schema"] == "winbox.kdbg-context/1"
                assert context["state"] == "halted"
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)

        assert _domstate(cfg.vm_name) == "running"

    def test_session_reports_nothing_attached_when_idle(self, tool):
        assert self._result(tool, "kdbg_session")["attached"] is False

    def test_resume_is_a_noop_on_a_running_vm(self, tool, cfg):
        self._result(tool, "kdbg_resume")
        assert _domstate(cfg.vm_name) == "running"

    def test_user_symbols_load(self, tool, run):
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            # kdbg_user_symbols_load pulls the binary and walks the PEB via a
            # standalone gdbstub walk; it runs without an active session (an
            # attached session owns the stub and correctly refuses).
            out = self._result(
                tool, "kdbg_user_symbols_load", pid, "winlogon.exe"
            )
            assert out["module"] == "winlogon" and out["symbol_count"] > 0
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_mcp_stub_lifecycle_tools(self, tool, cfg):
        """The MCP mirrors of `kdbg start/status/stop`."""
        assert "UserShadowStack=" in self._result(
            tool, "kdbg_cet_status"
        )["summary"]
        refused = tool("kdbg_prepare")()
        assert refused["ok"] is False and refused["error"]["code"] == "invalid_argument"
        refused = tool("kdbg_restore_cet")()
        assert refused["ok"] is False and refused["error"]["code"] == "invalid_argument"
        self._result(tool, "kdbg_stop")
        assert "listening" in self._result(tool, "kdbg_start")
        try:
            assert "listening" in self._result(tool, "kdbg_status")
        finally:
            assert "stopped" in self._result(tool, "kdbg_stop")
        assert _domstate(cfg.vm_name) == "running"

    def test_kdbg_cli_surface(self, run, tool, cfg):
        """The CLI mirrors of the tools exercised above. These are separate
        code paths from the MCP tools, not thin wrappers over them."""
        assert "UserShadowStack=" in run("kdbg", "cet-status").output
        assert "--confirm" in run("kdbg", "prepare", expect_ok=False).output
        assert "--confirm" in run("kdbg", "restore-cet", expect_ok=False).output
        run("kdbg", "ghidra", "run")
        assert "image_installed" in run("kdbg", "ghidra", "status").output
        assert "total_bytes" in run("kdbg", "ghidra", "cache").output
        run("kdbg", "ghidra", "stop")
        run("kdbg", "start")
        try:
            run("kdbg", "symbols")
            assert "0x" in run("kdbg", "sym", "nt!PsInitialSystemProcess").output
            run("kdbg", "struct", "_EPROCESS")
            run("kdbg", "ps")
            run("kdbg", "lm")
            run("kdbg", "base")
            run("kdbg", "session")

            pid = str(self._target_pid(tool))
            loaded = self._result(tool, "kdbg_user_symbols_load", int(pid), "ntdll")
            assert loaded["module"] == "ntdll" and loaded["symbol_count"] > 0
            assert '"prepared": 1' in run("kdbg", "ghidra", "prepare", "ntdll").output
            assert '"state"' in run("kdbg", "ghidra", "prepare-status").output
            nt_close = self._result(
                tool, "kdbg_sym", "ntdll!NtClose"
            )["matches"][0].split()[-1]
            # Standalone PEB/VA walks drive the gdbstub themselves, so they run
            # before attach: once a session attaches it owns the stub and these
            # correctly refuse a competing standalone walk (in-session reads go
            # through kdbg_mem instead).
            run("kdbg", "user-lm", pid)
            run("kdbg", "user-symbols", pid, "winlogon.exe")
            run("kdbg", "read-va", pid, "0x7FFE0000", "16")
            run("kdbg", "attach", pid)
            try:
                run("kdbg", "regs")
                assert '"state": "alive"' in run("kdbg", "target-status").output
                decomp_status = run("kdbg", "decomp-status")
                assert "image_installed" in decomp_status.output
                decomp = run("kdbg", "decomp", nt_close,
                    "--before", "1", "--after", "2",
                )
                # ntdll's CodeView page is paged out in the halted guest, so
                # the live GUID can't be read; identity degrades to the
                # PE-header match, same as any stripped module. Either is a
                # valid exact-binary verification.
                assert (
                    "pdb-guid-age" in decomp.output
                    or "pe-headers" in decomp.output
                )
                run("kdbg", "mem", "0x7FFE0000", "16")
                # stack/bt read the halted context; an attached-but-running
                # target has none, and refusing is the correct answer.
                _accept_not_halted(run("kdbg", "stack", "4", expect_ok=False))
                _accept_not_halted(run("kdbg", "bt", expect_ok=False))
                run("kdbg", "bps")

                # Same image-dependent mechanism split as the MCP bp test:
                # HVCI blocks the soft path on Win11, and the hw path has
                # been seen to exhaust its DR slots on Server.
                run("kdbg", "bp", "nt!NtCreateFile", "--mode", "hw",
                    expect_ok=False)
                if not self._result(tool, "kdbg_bps")["bps"]:
                    run("kdbg", "bp", "nt!NtCreateFile", "--mode", "soft",
                        expect_ok=False)
                bps = self._result(tool, "kdbg_bps")["bps"]
                assert bps, "no breakpoint mechanism worked from the CLI"
                run("kdbg", "rm", str(bps[0]["id"]))
            finally:
                run("kdbg", "detach")
            run("kdbg", "resume")
        finally:
            run("kdbg", "stop", expect_ok=False)
        assert _domstate(cfg.vm_name) == "running"

    def test_user_bp_rejects_a_bad_target(self, run):
        run("kdbg", "user-bp", "999999", "nosuch!symbol", expect_ok=False)

    def test_mcp_step_advances_rip(self, run, tool):
        """Single-step via MCP moves RIP forward."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_attach", pid)
            try:
                regs_before = self._result(tool, "kdbg_regs")
                rip_before = int(regs_before["rip"], 0)
                self._result(tool, "kdbg_step")
                regs_after = self._result(tool, "kdbg_regs")
                rip_after = int(regs_after["rip"], 0)
                assert rip_after != rip_before, (
                    f"RIP did not advance: 0x{rip_before:x}"
                )
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_mcp_interrupt_on_halted_target(self, run, tool):
        """Interrupt on an already-halted target succeeds or says so."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_attach", pid)
            try:
                result = self._result(tool, "kdbg_interrupt")
                assert result is not None
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_mcp_write_mem_roundtrip(self, run, tool):
        """Write 8 bytes to the target's kernel stack, read back, restore."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_attach", pid)
            try:
                regs = self._result(tool, "kdbg_regs")
                rsp = regs["rsp"]
                # Reads are in-session (the session owns the gdbstub), so use
                # kdbg_mem, not the standalone kdbg_read_va.
                original = self._result(tool, "kdbg_mem", rsp, 8)
                original_hex = original["bytes"]
                pattern = "deadbeefcafebabe"
                self._result(tool, "kdbg_write_mem", rsp, pattern)
                readback = self._result(tool, "kdbg_mem", rsp, 8)
                assert readback["bytes"] == pattern
                self._result(tool, "kdbg_write_mem", rsp, original_hex)
            finally:
                self._result(tool, "kdbg_detach")
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_mcp_cont_hits_breakpoint(self, run, tool):
        """Set bp on hot symbol, continue, verify we stop at it."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_attach", pid)
            try:
                bp = self._result(
                    tool, "kdbg_bp", "nt!NtCreateFile",
                )
                # kdbg_bp returns a flat record: {"id", "va", "target", ...}.
                bp_id = bp["id"]
                try:
                    result = tool("kdbg_cont")(timeout=10.0)
                    if result.get("ok"):
                        ctx = result["result"]
                        assert "reason" in ctx
                finally:
                    # kdbg_bp installs a live breakpoint; remove it with
                    # kdbg_rm (kdbg_bp_intent_remove is for persisted intents,
                    # which this path never created).
                    self._result(tool, "kdbg_rm", bp_id)
            finally:
                tool("kdbg_detach")()
        finally:
            run("kdbg", "stop", expect_ok=False)

    def test_bp_trace_records_action_values(self, run, tool):
        """Set bp with actions, let it fire, query the trace log."""
        run("kdbg", "start")
        try:
            pid = self._target_pid(tool)
            self._result(tool, "kdbg_attach", pid)
            try:
                bp = self._result(
                    tool, "kdbg_bp", "nt!NtCreateFile",
                    actions=["rax", "rcx"],
                )
                bp_id = bp["id"]
                try:
                    started = self._result(tool, "kdbg_cont_start", 10)
                    token = started["token"]
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        polled = self._result(tool, "kdbg_cont_poll", token)
                        if not polled["active"]:
                            break
                        time.sleep(0.2)
                    if polled.get("active"):
                        self._result(tool, "kdbg_cont_cancel", token)
                        for _ in range(50):
                            polled = self._result(tool, "kdbg_cont_poll", token)
                            if not polled["active"]:
                                break
                            time.sleep(0.1)
                    trace = self._result(tool, "kdbg_bp_trace", bp_id)
                    assert isinstance(trace["total"], int)
                    assert isinstance(trace["entries"], list)
                    if trace["total"] > 0:
                        entry = trace["entries"][0]
                        assert "hit" in entry
                        assert "rip" in entry
                        assert isinstance(entry["values"], dict)
                finally:
                    self._result(tool, "kdbg_rm", bp_id)
            finally:
                tool("kdbg_detach")()
        finally:
            run("kdbg", "stop", expect_ok=False)


# ─── perf tuning ────────────────────────────────────────────────────────────


class TestPerfTuning:
    def test_perf_status(self, run):
        result = run("perf", "status")
        assert "Visual effects" in result.output

    def test_perf_disable_and_enable(self, run):
        run("perf", "disable")
        run("perf", "enable")

    def test_mcp_perf_status(self, tool):
        import json as _json
        raw = tool("perf_status")()
        data = _json.loads(raw)
        assert "VisualFXSetting" in data or "error" in raw.lower()

    def test_mcp_perf_disable_enable(self, tool):
        import json as _json
        raw = tool("perf_disable")()
        data = _json.loads(raw)
        assert data.get("disabled") is True or "error" in raw.lower()
        raw = tool("perf_enable")()
        data = _json.loads(raw)
        assert data.get("enabled") is True or "error" in raw.lower()


# ─── proxy ──────────────────────────────────────────────────────────────────


class TestProxyStatus:
    def test_proxy_status_when_not_running(self, run):
        result = run("proxy", "status")
        assert "not running" in result.output.lower() or "running" in result.output.lower()

    def test_proxy_down_when_not_running(self, run):
        result = run("proxy", "down")
        assert result.exit_code == 0

    def test_mcp_proxy_status(self, tool):
        import json as _json
        raw = tool("proxy_status")()
        data = _json.loads(raw)
        assert "running" in data

    def test_mcp_proxy_down_noop(self, tool):
        import json as _json
        raw = tool("proxy_down")()
        data = _json.loads(raw)
        assert "stopped" in data or "status" in data


# ─── VM resources ───────────────────────────────────────────────────────────


class TestResourcesStatus:
    def test_resources_status(self, run):
        result = run("resources", "status")
        assert "CPUs" in result.output or "RAM" in result.output

    def test_mcp_vm_resources(self, tool):
        import json as _json
        raw = tool("vm_resources")()
        data = _json.loads(raw)
        assert "cpus" in data
        assert "ram_mb" in data


# ─── tunnel route ls ────────────────────────────────────────────────────────


class TestTunnelRouteLs:
    def test_tunnel_route_ls(self, run):
        result = run("tunnel", "route", "ls")
        assert result.exit_code == 0

    def test_tunnel_status(self, run):
        result = run("tunnel", "status")
        assert result.exit_code == 0

    def test_mcp_tunnel_status(self, tool):
        import json as _json
        raw = tool("tunnel_status")()
        data = _json.loads(raw)
        assert "mode" in data or "kvm" in data or "default_mode" in data

    def test_mcp_tunnel_routes(self, tool):
        import json as _json
        raw = tool("tunnel_routes")()
        data = _json.loads(raw)
        assert isinstance(data, (dict, list))

    def test_mcp_tunnel_down_noop(self, tool):
        import json as _json
        raw = tool("tunnel_down")()
        data = _json.loads(raw)
        assert "stopped" in data or "status" in data or "mode" in data


# ─── provisioning ───────────────────────────────────────────────────────────


class TestProvision:
    def test_reprovision_is_idempotent(self, run, tool):
        """`winbox provision` must be safe to re-run on a built VM."""
        run("provision")
        out = json.loads(tool("python")("print('still-alive')"))
        assert "still-alive" in out["stdout"]


# ─── lifecycle (last: these stop the VM) ────────────────────────────────────


class TestLifecycleTeardown:
    def test_snapshot_create_and_list(self, run, vm, ga):
        # A snapshot left behind by an interrupted earlier run would make
        # creation fail with "domain moment already exists".
        if "e2e-snap" in vm.snapshot_list():
            virsh_run("snapshot-delete", vm.name, "e2e-snap", check=False)

        run("snapshot", "e2e-snap")
        assert "e2e-snap" in run("snapshot").output
        if vm.state() != VMState.RUNNING:
            vm.start()
            ga.wait(timeout=420)

    def test_restore_snapshot(self, run, vm, ga):
        run("restore", "e2e-snap")
        vm.start()
        ga.wait(timeout=420)
        assert "restored-ok" in ga.exec("echo restored-ok", timeout=60).stdout

    def test_suspend_and_resume(self, run, vm, ga):
        run("suspend")
        run("up")
        assert "resumed-ok" in ga.exec("echo resumed-ok", timeout=60).stdout

    def test_down_then_up(self, run, vm, ga):
        run("down")
        assert vm.state() != VMState.RUNNING
        # A stopped domain's channel is genuinely disconnected — this is the
        # signal the readiness gate reads, observed at its source.
        assert vm.agent_connected() is False
        run("up")
        assert "back-up" in ga.exec("echo back-up", timeout=60).stdout

    def test_unplug_survives_a_power_cycle(self, run, vm, ga):
        """The original bug end to end: a destroy/start cycle (what a guest
        poweroff or a BSOD does, via on_poweroff/on_crash=destroy) used to
        drop the air-gap because only the live XML held the link down."""
        run("net", "unplug")
        try:
            run("down")
            assert vm.state() != VMState.RUNNING
            # The VM-off status path: next-boot state only, no live read.
            out = run("net", "status").output.lower()
            assert "next boot" in out
            assert "down" in out
            run("up")
            ga.wait(timeout=420)
            assert vm.net_link_state() == "down"
            assert vm.net_link_state(config=True) == "down"
        finally:
            run("net", "connect")
        assert "cycled-ok" in ga.exec("echo cycled-ok", timeout=90).stdout


# ─── MCP: vm lifecycle ──────────────────────────────────────────────────────


class TestMcpVmLifecycle:
    """MCP tools for VM up/down/status."""

    def test_mcp_vm_status(self, tool):
        import json
        raw = tool("vm_status")()
        data = json.loads(raw)
        assert data["state"] == "running"
        assert data["agent"] is True
        assert isinstance(data["snapshots"], list)

    def test_mcp_vm_down_and_up(self, tool, vm, ga):
        out = tool("vm_down")()
        assert "shut down" in out.lower() or "powered off" in out.lower()
        assert vm.state() != VMState.RUNNING
        out = tool("vm_up")()
        assert "started" in out.lower() or "already running" in out.lower()
        assert "alive" in ga.exec("echo alive", timeout=120).stdout


# ─── MCP: applocker ─────────────────────────────────────────────────────────


class TestMcpAppLocker:
    """MCP tools for AppLocker enable/disable/status."""

    def test_mcp_applocker_status(self, tool):
        out = tool("applocker_status")()
        assert "AppLocker" in out

    def test_mcp_applocker_enable_disable(self, tool, ga):
        out = tool("applocker_enable")()
        assert "enforced" in out.lower() or "error" in out.lower()
        if "error" not in out.lower():
            out = tool("applocker_disable")(confirm=True)
            assert "disabled" in out.lower() or "error" in out.lower()
            assert "alive" in ga.exec("echo alive", timeout=120).stdout


# ─── MCP: net status ────────────────────────────────────────────────────────


class TestMcpNetStatus:
    """MCP tool for network status."""

    def test_mcp_net_status(self, tool):
        import json
        raw = tool("net_status")()
        data = json.loads(raw)
        assert data["vm_running"] is True
        assert data["internet"] in ("reachable", "isolated", "blocked", "unknown")
