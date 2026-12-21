# winbox post-install provisioning script
# Runs inside Windows VM via:
#   - bootstrap.ps1 (firstboot) - files in C:\Provision\
#   - winbox provision (re-run) - files in Z:\tools\

$ErrorActionPreference = "Continue"

Write-Host "[*] winbox provisioning started"

$script:ProvisionFailed = $false

# Determine where our files are (firstboot vs re-provision)
if (Test-Path "C:\Provision\provision.ps1") {
    $provDir = "C:\Provision"
} else {
    $provDir = "Z:\tools"
}

# --- Disable Defender (tools get flagged) ---
Write-Host "[*] Disabling Windows Defender..."
try {
    Set-MpPreference -DisableRealtimeMonitoring $true
    Set-MpPreference -DisableIOAVProtection $true
    Set-MpPreference -DisableBehaviorMonitoring $true
    Set-MpPreference -DisableBlockAtFirstSeen $true
    Set-MpPreference -DisableScriptScanning $true
    # Disable via registry for persistence across reboots
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Force | Out-Null
    New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" `
        -Name DisableAntiSpyware -Value 1 -PropertyType DWORD -Force | Out-Null
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Force | Out-Null
    New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" `
        -Name DisableRealtimeMonitoring -Value 1 -PropertyType DWORD -Force | Out-Null
    Write-Host "[+] Defender disabled"
} catch {
    Write-Host "[!] Could not fully disable Defender: $_"
}

# --- RunEx (credentialed execution helper) ---
$runExSource = "$provDir\RunEx.exe"
$runExTarget = "C:\Tools\RunEx.exe"
$runExSha256 = "7fcef8419f3829e3dcab167d071203097db9ef7a2aff97360d15a2933956fa6b"
try {
    if (-not (Test-Path $runExSource)) { throw "RunEx.exe is missing from provisioning payload" }
    if ((Get-FileHash $runExSource -Algorithm SHA256).Hash.ToLowerInvariant() -ne $runExSha256) {
        throw "RunEx.exe payload failed SHA-256 verification"
    }
    New-Item -ItemType Directory -Path "C:\Tools" -Force | Out-Null
    Copy-Item $runExSource $runExTarget -Force
    if ((Get-FileHash $runExTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ne $runExSha256) {
        throw "installed RunEx.exe failed SHA-256 verification"
    }
    Write-Host "[+] RunEx installed at $runExTarget"
} catch {
    Write-Host "[!] RunEx installation failed: $_"
    $script:ProvisionFailed = $true
}

# --- Ligolo agent (tunnel pivot) ---
$ligoloSource = "$provDir\ligolo-agent.exe"
$ligoloTarget = "C:\Tools\ligolo-agent.exe"
$ligoloSha256 = "1c7581cb54dab15b61cc8b5fee944d12f8cf96510f993637b91ce57aecbacaa0"
try {
    if (-not (Test-Path $ligoloSource)) { throw "ligolo-agent.exe missing from payload (optional)" }
    if ((Get-FileHash $ligoloSource -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ligoloSha256) {
        throw "ligolo-agent.exe payload failed SHA-256 verification"
    }
    New-Item -ItemType Directory -Path "C:\Tools" -Force | Out-Null
    Copy-Item $ligoloSource $ligoloTarget -Force
    if ((Get-FileHash $ligoloTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ligoloSha256) {
        throw "installed ligolo-agent.exe failed SHA-256 verification"
    }
    Write-Host "[+] Ligolo agent installed at $ligoloTarget"
} catch {
    Write-Host "[!] Ligolo agent installation skipped: $_"
}

# --- Disable Firewall ---
Write-Host "[*] Disabling firewall..."
try {
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
    Write-Host "[+] Firewall disabled"
} catch {
    Write-Host "[!] Could not disable firewall: $_"
}

# --- Disable DNS reverse lookups (kills performance over NAT/VPN) ---
Write-Host "[*] Disabling DNS reverse lookups..."
try {
    # Disable netbios over TCP/IP on all adapters (stops NBNS broadcast spam)
    Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | ForEach-Object {
        $_.SetTcpipNetbios(2) | Out-Null  # 2 = disable
    }
    # Disable DNS registration and reverse lookup via registry
    New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" `
        -Name DisableReverseAddressRegistrations -Value 1 -PropertyType DWORD -Force | Out-Null
    # Disable LLMNR (Link-Local Multicast Name Resolution)
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force | Out-Null
    New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
        -Name EnableMulticast -Value 0 -PropertyType DWORD -Force | Out-Null
    Write-Host "[+] Reverse lookups and LLMNR disabled"
} catch {
    Write-Host "[!] Could not disable reverse lookups: $_"
}

# --- OpenSSH Server (from bundled zip, no Windows Update dependency) ---
Write-Host "[*] Installing OpenSSH Server..."
$opensshZip = "$provDir\OpenSSH-Win64.zip"
try {
    if (Test-Path $opensshZip) {
        $installDir = "$env:ProgramFiles\OpenSSH"
        Expand-Archive -Path $opensshZip -DestinationPath $env:ProgramFiles -Force
        # The zip extracts to OpenSSH-Win64/, rename to OpenSSH
        if (Test-Path "$env:ProgramFiles\OpenSSH-Win64") {
            if (Test-Path $installDir) { Remove-Item $installDir -Recurse -Force }
            Rename-Item "$env:ProgramFiles\OpenSSH-Win64" $installDir
        }
        & "$installDir\install-sshd.ps1" | Out-Null
        if ($env:Path -notlike "*$installDir*") {
            $machPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
            if ($machPath -notlike "*$installDir*") {
                [Environment]::SetEnvironmentVariable("Path", "$machPath;$installDir", [EnvironmentVariableTarget]::Machine)
            }
            $env:Path += ";$installDir"
        }
    } else {
        # Fallback: install from Windows Update (re-provision without bundled zip)
        Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
    }
    Start-Service sshd
    Set-Service -Name sshd -StartupType Automatic
    Write-Host "[+] OpenSSH Server running"
} catch {
    Write-Host "[!] Could not install/start OpenSSH: $_"
}

# --- SSH key auth ---
Write-Host "[*] Configuring SSH key auth..."
$pubkeyPath = "$provDir\.ssh_pubkey"
if (Test-Path $pubkeyPath) {
    try {
        $pubkey = Get-Content $pubkeyPath -Raw
        $authKeys = "C:\ProgramData\ssh\administrators_authorized_keys"
        Set-Content -Path $authKeys -Value $pubkey.Trim()
        icacls $authKeys /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F" | Out-Null
        Write-Host "[+] SSH key configured"
    } catch {
        Write-Host "[!] Could not configure SSH key: $_"
    }
} else {
    Write-Host "[!] No SSH pubkey found at $pubkeyPath - skipping key auth"
}

# --- VirtIO-FS (host filesystem via shared memory, replaces SMB) ---
Write-Host "[*] Setting up VirtIO-FS..."
$winfspMsi = "$provDir\winfsp.msi"
try {
    # Install WinFsp (user-mode filesystem framework required by VirtIO-FS)
    Write-Host "[*] Installing WinFsp..."
    $winfspBat = "C:\winbox-winfsp-install.bat"
    $winfspLog = "C:\winbox-winfsp-install.log"
    $batLines = @(
        "@echo off",
        "msiexec.exe /i `"$winfspMsi`" /qn /norestart INSTALLLEVEL=1000 > `"$winfspLog`" 2>&1"
    )
    Set-Content -Path $winfspBat -Value $batLines -Encoding ASCII
    $proc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", $winfspBat `
        -Wait -PassThru -WindowStyle Hidden
    Remove-Item $winfspBat -Force -ErrorAction SilentlyContinue
    Write-Host "[+] WinFsp installed (exit code: $($proc.ExitCode))"
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        if (Test-Path $winfspLog) {
            Write-Host "--- winfsp-install.log ---"
            Get-Content $winfspLog | ForEach-Object { Write-Host $_ }
            Write-Host "--- end winfsp-install.log ---"
        }
        $script:ProvisionFailed = $true
        Write-Host "[!] WinFsp installer failed - marking provisioning as failed"
    }

    # Find virtiofs.exe - bundled in provision payload or already installed
    $viofsExe = $null
    if (Test-Path "$provDir\virtiofs.exe") {
        $viofsExe = "$provDir\virtiofs.exe"
    } elseif (Test-Path "C:\virtiofs\virtiofs.exe") {
        $viofsExe = "C:\virtiofs\virtiofs.exe"
    }

    if ($viofsExe) {
        # Copy virtiofs.exe to a permanent location
        $viofsDir = "C:\virtiofs"
        New-Item -ItemType Directory -Path $viofsDir -Force | Out-Null
        if ($viofsExe -ne "$viofsDir\virtiofs.exe") {
            Copy-Item $viofsExe "$viofsDir\virtiofs.exe" -Force
        }

        # Register the VirtioFsSvc service - mounts VirtIO-FS as a drive letter
        $svcName = "VirtioFsSvc"
        $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($existing) {
            Stop-Service $svcName -Force -ErrorAction SilentlyContinue
            sc.exe delete $svcName | Out-Null
            Start-Sleep -Seconds 2
        }
        sc.exe create $svcName binPath= "`"$viofsDir\virtiofs.exe`" -m Z: -t winbox_share" start= auto depend= "WinFsp.Launcher/VirtioFsDrv" | Out-Null
        Write-Host "[+] VirtioFsSvc registered (Z: = winbox_share)"

        # Start the service (will mount Z: if the VirtIO-FS device is present)
        Start-Service $svcName -ErrorAction SilentlyContinue
        if ((Get-Service $svcName).Status -eq "Running") {
            Write-Host "[+] VirtioFsSvc running - Z: mounted"
        } else {
            Write-Host "[!] VirtioFsSvc did not start (normal during firstboot provisioning)"
        }
    } else {
        Write-Host "[!] virtiofs.exe not found - VirtIO-FS will not be available"
    }
} catch {
    Write-Host "[!] VirtIO-FS setup error: $_"
}

# --- Python (regular installer - pip, py.exe, registry) ---
# Same pipeline-stopped trap as spice-guest-tools (commit 3fef916): running the
# Python 3.13 installer under `Start-Process -NoNewWindow -Wait` intermittently
# kills PowerShell's transcript pipeline mid-install with
# "TerminatingError: The pipeline has been stopped", which escapes try/catch
# and aborts provision.ps1 before the sentinel is written.
#
# Fix: write a .bat wrapper in a space-free path, invoke it via a hidden
# cmd.exe with CREATE_NEW_CONSOLE semantics (-WindowStyle Hidden, NOT
# -NoNewWindow). The child console is fully detached from PowerShell's
# stdin/stdout/stderr, so nothing the installer emits can race the PS
# transcript. The .bat wrapper avoids `cmd /c`'s rule-2 quote stripping
# (more than 2 quotes + `&`/`>` -> first and last `"` get stripped,
# mangling the exe path) and PS 5.1's buggy ArgumentList quoting.
Write-Host "[*] Installing Python..."
$pythonExe   = "$provDir\python-3.13.13-amd64.exe"
$pythonEmbed = "$provDir\python-3.13.13-embed-amd64.zip"
$pythonLog   = "C:\winbox-python-install.log"
$pyEmbedDir  = "C:\Python313"
# ProductType 1 = client (Windows 11), 2/3 = server.
$isClient = ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1)
try {
    if ($isClient -and (Test-Path $pythonEmbed)) {
        # Windows 11 can't run the Python WiX *bundle* installer under the
        # SYSTEM/session-0 context the guest agent provides (it deadlocks /
        # returns 1601 — single MSIs like WinFsp are fine, only the Burn
        # bootstrapper breaks). Use the embeddable zip instead: no installer,
        # just python.exe + stdlib (ctypes/winreg/…), which is what the winbox
        # MCP tools run on.
        Write-Host "[*] Client SKU detected - using Python embeddable..."
        if (Test-Path $pyEmbedDir) { Remove-Item $pyEmbedDir -Recurse -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($pythonEmbed, $pyEmbedDir)
        # Enable `import site` + a site-packages dir so pip-installed modules import.
        $pth = Get-ChildItem "$pyEmbedDir\python*._pth" | Select-Object -First 1
        if ($pth) {
            $lines = (Get-Content $pth.FullName) -replace '^\s*#\s*import site', 'import site'
            if ($lines -notcontains 'Lib\site-packages') { $lines += 'Lib\site-packages' }
            Set-Content $pth.FullName $lines
        }
        New-Item -ItemType Directory -Force -Path "$pyEmbedDir\Lib\site-packages" | Out-Null
        # Put python.exe on the machine PATH (picked up after the provisioning
        # reboot, which is when the guest agent — hence the MCP tools — restart).
        $mp = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($mp -notlike "*$pyEmbedDir*") {
            [Environment]::SetEnvironmentVariable("Path", "$mp;$pyEmbedDir", "Machine")
        }
        # Bootstrap pip best-effort (the VM still has network during provisioning).
        try {
            $gp = "$env:TEMP\get-pip.py"
            Invoke-WebRequest -UseBasicParsing "https://bootstrap.pypa.io/get-pip.py" -OutFile $gp -TimeoutSec 60
            & "$pyEmbedDir\python.exe" $gp --no-warn-script-location 2>&1 | Out-Null
            Write-Host "[+] Python embeddable installed (with pip)"
        } catch {
            Write-Host "[+] Python embeddable installed (pip bootstrap skipped: $_)"
        }
    } elseif (Test-Path $pythonExe) {
        # Server 2022: the full WiX installer works. Run it directly with its own
        # /log (piping through cmd makes Start-Process -Wait hang) and a timeout.
        $proc = Start-Process -FilePath $pythonExe -PassThru -WindowStyle Hidden `
            -ArgumentList "/quiet", "/log", $pythonLog, "InstallAllUsers=1", "PrependPath=1", `
                          "Include_pip=1", "Include_tcltk=0", "Include_doc=0", `
                          "Include_test=0", "CompileAll=0"
        if ($proc.WaitForExit(300000)) {
            if ($proc.ExitCode -eq 0) { Write-Host "[+] Python installed" }
            else { Write-Host "[!] Python installer exited $($proc.ExitCode) - continuing without Python" }
        } else {
            Write-Host "[!] Python install timed out - continuing without Python"
            try { $proc | Stop-Process -Force -ErrorAction SilentlyContinue } catch {}
            Get-Process -Name "python-3.13.13-amd64", "msiexec" -ErrorAction SilentlyContinue |
                Stop-Process -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host "[!] No Python installer found in payload - skipping"
    }
} catch {
    Write-Host "[!] Python install failed: $_ - continuing without Python"
}

# --- x64dbg (debugger - extract to C:\Tools\x64dbg) ---
# PS 5.1's Expand-Archive blows up on this zip (pluginsdk/ has many small
# files and the recovery path tries to Remove-Item files it hasn't written
# yet, which raises a pipeline-stop that escapes the outer try/catch).
# .NET's ZipFile is faster and doesn't have that bug.
Write-Host "[*] Installing x64dbg..."
$x64dbgZip = "$provDir\x64dbg.zip"
try {
    if (Test-Path $x64dbgZip) {
        $x64dbgDir = "C:\Tools\x64dbg"
        if (Test-Path $x64dbgDir) {
            Remove-Item $x64dbgDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($x64dbgZip, $x64dbgDir)

        # Add release\x32 and release\x64 to system PATH so x32dbg/x64dbg are runnable
        $x32Bin = "$x64dbgDir\release\x32"
        $x64Bin = "$x64dbgDir\release\x64"
        if (Test-Path $x64Bin) {
            $machPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
            foreach ($bin in @($x32Bin, $x64Bin)) {
                if ((Test-Path $bin) -and ($machPath -notlike "*$bin*")) {
                    $machPath = "$machPath;$bin"
                }
            }
            [Environment]::SetEnvironmentVariable("Path", $machPath, [EnvironmentVariableTarget]::Machine)
            Write-Host "[+] x64dbg installed at $x64dbgDir"
        } else {
            Write-Host "[!] x64dbg extracted but release\x64 not found - unexpected zip layout"
        }
    } else {
        Write-Host "[!] x64dbg zip not found at $x64dbgZip - skipping"
    }
} catch {
    Write-Host "[!] x64dbg install failed: $_"
}

# --- spice-guest-tools (QXL display driver + vdagent for clipboard/resize) ---
# Present only when the build was --display spice (payload-presence gate). This
# is best-effort: spice is not load-bearing (only clipboard + dynamic resize
# degrade without it), so a failure logs and continues and NEVER sets
# $script:ProvisionFailed.
#
# Install via the hardened wrapper (same as WinFsp/Python above, see the
# pipeline-stopped note at the Python block): a .bat in a space-free path
# invoked through a hidden cmd.exe with CREATE_NEW_CONSOLE semantics
# (-WindowStyle Hidden, NOT -NoNewWindow). The original spice integration
# (commit d79ca51) used -NoNewWindow and its QXL driver step intermittently
# killed this pipeline mid-provision ("The pipeline has been stopped"), which
# is exactly what the detached console avoids.
$spiceExe = "$provDir\spice-guest-tools.exe"
if (Test-Path $spiceExe) {
    Write-Host "[*] Installing spice-guest-tools (QXL + vdagent)..."
    try {
        $spiceBat = "C:\winbox-spice-install.bat"
        $spiceLog = "C:\winbox-spice-install.log"
        $batLines = @(
            "@echo off",
            # NSIS installer: /S = silent.
            "`"$spiceExe`" /S > `"$spiceLog`" 2>&1"
        )
        Set-Content -Path $spiceBat -Value $batLines -Encoding ASCII
        $proc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", $spiceBat `
            -Wait -PassThru -WindowStyle Hidden
        Remove-Item $spiceBat -Force -ErrorAction SilentlyContinue
        if ($proc.ExitCode -eq 0) {
            Write-Host "[+] spice-guest-tools installed"
        } else {
            Write-Host "[!] spice-guest-tools exit code $($proc.ExitCode) - continuing (best-effort)"
            if (Test-Path $spiceLog) {
                Write-Host "--- spice-install.log ---"
                Get-Content $spiceLog | ForEach-Object { Write-Host $_ }
                Write-Host "--- end spice-install.log ---"
            }
        }
    } catch {
        Write-Host "[!] spice-guest-tools install error: $_ - continuing (best-effort)"
    }

    # Update QXL DOD driver from virtio-win ISO if a newer version is available.
    # spice-guest-tools bundles an older QXL driver; the virtio-win ISO typically
    # ships a newer one that fixes SPICE auto-resize on Windows 10/11.
    try {
        $virtioVol = Get-Volume | Where-Object { $_.FileSystemLabel -match 'virtio-win' }
        if ($virtioVol) {
            $vwiDrive = "$($virtioVol.DriveLetter):"
            $qxlInf = "$vwiDrive\qxldod\w10\amd64\qxldod.inf"
            if (Test-Path $qxlInf) {
                Write-Host "[*] Updating QXL DOD driver from virtio-win ISO..."
                $out = & pnputil /add-driver $qxlInf /install 2>&1
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "[+] QXL DOD driver updated from virtio-win ISO"
                } else {
                    Write-Host "[!] QXL DOD driver update exited $LASTEXITCODE - continuing"
                }
            }
        }
    } catch {
        Write-Host "[!] QXL DOD driver update error: $_ - continuing (best-effort)"
    }
}

# --- Skip Windows Boot Manager menu (boot default immediately) ---
Write-Host "[*] Disabling boot manager menu..."
try {
    & bcdedit /timeout 0 | Out-Null
    Write-Host "[+] Boot manager timeout = 0"
} catch {
    Write-Host "[!] Could not set bcdedit timeout: $_"
}

# --- Add Z:\tools to system PATH ---
Write-Host "[*] Adding Z:\tools to system PATH..."
try {
    $machPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
    if ($machPath -notlike '*Z:\tools*') {
        [Environment]::SetEnvironmentVariable("Path", "$machPath;Z:\tools", [EnvironmentVariableTarget]::Machine)
        Write-Host "[+] Z:\tools added to system PATH"
    } else {
        Write-Host "[+] Z:\tools already in system PATH"
    }
} catch {
    Write-Host "[!] Could not add Z:\tools to PATH: $_"
}

Write-Host "[+] winbox provisioning complete"

# --- Sentinel: proves provision.ps1 ran end-to-end ---
# boot_for_provisioning in installer.py checks for this file after the
# post-provision reboot. Without it, bootstrap.ps1's finally-block shutdown
# would mask any parse error or crash and leave us with a broken VM.
if ($script:ProvisionFailed) {
    Write-Host "[!] Provisioning had fatal failures - sentinel NOT written; _verify_provisioning will abort setup"
} else {
    Set-Content -Path C:\winbox-provisioned.ok -Value "ok" -Force -ErrorAction SilentlyContinue
    Write-Host "[+] Sentinel written"
}
