"""Performance tuning — disable/enable Windows animations and visual effects."""

from __future__ import annotations

import click

from winbox.cli import console, needs_vm
from winbox.config import Config
from winbox.vm import VM, GuestAgent, GuestAgentError

_SID_LOOKUP = (
    "$sid = (Get-CimInstance Win32_UserProfile "
    "| Where-Object { $_.LocalPath -like '*Administrator' }).SID"
)

_DISABLE_PS = rf"""
{_SID_LOOKUP}
$hku = "Registry::HKU\$sid"

# Visual effects — best performance
$null = New-Item -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Force -EA SilentlyContinue
Set-ItemProperty -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Value 2

# Animations via reg.exe (PowerShell New-Item fails on Explorer\Advanced ACLs)
& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarAnimations /t REG_DWORD /d 0 /f | Out-Null
& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewAlphaSelect /t REG_DWORD /d 0 /f | Out-Null
& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewShadow /t REG_DWORD /d 0 /f | Out-Null

# Desktop effects
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "UserPreferencesMask" -Value ([byte[]](0x90,0x12,0x03,0x80,0x10,0x00,0x00,0x00))
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "MinAnimate" -Value "0"
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "MenuShowDelay" -Value "0"
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "DragFullWindows" -Value "0"

# Transparency
$null = New-Item -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Force -EA SilentlyContinue
Set-ItemProperty -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "EnableTransparency" -Value 0

# Cortana
$null = New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Force -EA SilentlyContinue
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name "AllowCortana" -Value 0

Stop-Process -Name explorer -Force -EA SilentlyContinue
Write-Host "OK"
"""

_ENABLE_PS = rf"""
{_SID_LOOKUP}
$hku = "Registry::HKU\$sid"

$null = New-Item -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Force -EA SilentlyContinue
Set-ItemProperty -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Value 1

& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarAnimations /t REG_DWORD /d 1 /f | Out-Null
& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewAlphaSelect /t REG_DWORD /d 1 /f | Out-Null
& reg add "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewShadow /t REG_DWORD /d 1 /f | Out-Null

Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "UserPreferencesMask" -Value ([byte[]](0x9E,0x3E,0x07,0x80,0x12,0x00,0x00,0x00))
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "MinAnimate" -Value "1"
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "MenuShowDelay" -Value "400"
Set-ItemProperty -Path "$hku\Control Panel\Desktop" -Name "DragFullWindows" -Value "1"

$null = New-Item -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Force -EA SilentlyContinue
Set-ItemProperty -Path "$hku\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "EnableTransparency" -Value 1

Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name "AllowCortana" -EA SilentlyContinue

Stop-Process -Name explorer -Force -EA SilentlyContinue
Write-Host "OK"
"""

_STATUS_PS = rf"""
{_SID_LOOKUP}
$hku = "Registry::HKU\$sid"

$vfx = (Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -EA SilentlyContinue).VisualFXSetting
$anim = (& reg query "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarAnimations 2>$null | Select-String "REG_DWORD" | ForEach-Object {{ ($_ -split '\s+')[-1] }})
$mask = (Get-ItemProperty "$hku\Control Panel\Desktop" -EA SilentlyContinue).UserPreferencesMask
$menu = (Get-ItemProperty "$hku\Control Panel\Desktop" -EA SilentlyContinue).MenuShowDelay
$trans = (Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -EA SilentlyContinue).EnableTransparency
$cortana = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -EA SilentlyContinue).AllowCortana

Write-Host "VisualFXSetting=$vfx"
Write-Host "TaskbarAnimations=$anim"
Write-Host "MenuShowDelay=$menu"
Write-Host "EnableTransparency=$trans"
Write-Host "AllowCortana=$cortana"
if ($mask) {{ Write-Host "UserPreferencesMask=$([BitConverter]::ToString($mask))" }}
"""


def _parse_status(stdout: str) -> dict:
    """Parse key=value status output into a dict."""
    info: dict = {}
    for line in stdout.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        info[key.strip()] = val.strip()
    return info


@click.group()
def perf() -> None:
    """Toggle Windows visual effects for VM performance."""
    pass


@perf.command("disable")
@needs_vm()
def perf_disable(cfg: Config, vm: VM, ga: GuestAgent) -> None:
    """Disable animations, transparency, and visual effects for best performance."""
    try:
        result = ga.exec_powershell(_DISABLE_PS, timeout=30)
    except GuestAgentError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    if "OK" in (result.stdout or ""):
        console.print("[green][+][/] Visual effects disabled (best performance)")
    else:
        console.print(f"[yellow][!][/] Script ran but output unexpected: {result.stdout}")
        if result.stderr:
            console.print(f"    {result.stderr.strip()}", markup=False)


@perf.command("enable")
@needs_vm()
def perf_enable(cfg: Config, vm: VM, ga: GuestAgent) -> None:
    """Restore default Windows animations and visual effects."""
    try:
        result = ga.exec_powershell(_ENABLE_PS, timeout=30)
    except GuestAgentError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)
    if "OK" in (result.stdout or ""):
        console.print("[green][+][/] Visual effects restored (defaults)")
    else:
        console.print(f"[yellow][!][/] Script ran but output unexpected: {result.stdout}")


@perf.command("status")
@needs_vm()
def perf_status(cfg: Config, vm: VM, ga: GuestAgent) -> None:
    """Show current visual effects settings."""
    try:
        result = ga.exec_powershell(_STATUS_PS, timeout=15)
    except GuestAgentError as e:
        console.print(f"[red][-][/] {e}")
        raise SystemExit(1)

    info = _parse_status(result.stdout or "")
    vfx = info.get("VisualFXSetting", "?")
    vfx_label = "best performance" if vfx == "2" else ("default" if vfx == "1" else "custom")
    console.print(f"  Visual effects:    {vfx_label} ({vfx})")
    console.print(
        f"  Taskbar anim:      {'off' if info.get('TaskbarAnimations') in ('0x0', '0') else 'on'}"
    )
    console.print(f"  Menu delay:        {info.get('MenuShowDelay', '?')} ms")
    console.print(
        f"  Transparency:      {'off' if info.get('EnableTransparency') == '0' else 'on'}"
    )
    console.print(f"  Cortana:           {'off' if info.get('AllowCortana') == '0' else 'on'}")


REGISTER = ("Target", [perf])
