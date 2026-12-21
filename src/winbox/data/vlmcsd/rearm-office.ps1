<#
.SYNOPSIS
    Rearm Office grace period and optionally attempt KMS activation via local vlmcsd.
.DESCRIPTION
    Three modes:
      -Rearm    Convert to VL license, remove old keys, rearm 30-day grace
      -KMS      Start vlmcsd on localhost, install VL license, set GVLK, activate
      -Status   Show current Office license status
    Binaries (vlmcsd.exe, vlmcs.exe) are auto-installed from Z:\vlmcsd\ if missing.
    If present, SHA-256 is verified — hash mismatch is a hard exit.
.EXAMPLE
    .\rearm-office.ps1 -Rearm
    .\rearm-office.ps1 -KMS
    .\rearm-office.ps1 -Status
#>
param(
    [switch]$Rearm,
    [switch]$KMS,
    [switch]$Status
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$virtioSource = "Z:\vlmcsd"

$expectedHashes = @{
    "vlmcsd.exe" = "d9260d509e430b8b76fa59ce2e7966f1a872a2734c77b6378cb7fd62910b4319"
    "vlmcs.exe"  = "c88633aa32556ac38be1d7820cebbccf31c52419c0998f49fc7f80e0c936e7ac"
}

function Ensure-Binary {
    param([string]$Name)
    $dest = Join-Path $scriptDir $Name

    if (Test-Path $dest) {
        $actual = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expectedHashes[$Name]) {
            Write-Error ("HASH MISMATCH for {0}`n  expected: {1}`n  actual:   {2}`nRemove the file and re-run to reinstall from Z:\." -f $Name, $expectedHashes[$Name], $actual)
            exit 1
        }
        Write-Host "Hash OK: $Name" -ForegroundColor DarkGray
        return
    }

    $src = Join-Path $virtioSource $Name
    if (Test-Path $src) {
        Write-Host "Installing $Name from $virtioSource ..." -ForegroundColor Yellow
        Copy-Item $src $dest -Force
        $actual = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expectedHashes[$Name]) {
            Remove-Item $dest -Force
            Write-Error ("HASH MISMATCH after copy for {0}`n  expected: {1}`n  actual:   {2}" -f $Name, $expectedHashes[$Name], $actual)
            exit 1
        }
        Write-Host "Installed and verified: $Name" -ForegroundColor Green
    } else {
        Write-Host "$Name not found locally or on Z:\. Skipping." -ForegroundColor DarkYellow
    }
}

Ensure-Binary "vlmcsd.exe"
Ensure-Binary "vlmcs.exe"

# Locate OSPP.VBS
$osppPaths = @(
    "$env:ProgramFiles\Microsoft Office\root\Office16\OSPP.VBS",
    "${env:ProgramFiles(x86)}\Microsoft Office\root\Office16\OSPP.VBS"
)
$ospp = $osppPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $ospp) {
    Write-Error "OSPP.VBS not found. Office not installed?"
    exit 1
}
$licDir = Split-Path $ospp | Split-Path | Join-Path -ChildPath "Licenses16"

function Show-Status {
    Write-Host "`n=== Office License Status ===" -ForegroundColor Cyan
    cscript //nologo "$ospp" /dstatus
}

function Install-VLLicense {
    # Install VL license files and GVLK, remove old keys
    $editions = @(
        @{ Name = "2021"; Filter = "ProPlus2021VL_KMS_Client_AE*.xrm-ms"; GVLK = "FXYTK-NJJ8C-GB6DW-3DYQT-6F7TH" },
        @{ Name = "2019"; Filter = "ProPlus2019VL_KMS_Client_AE*.xrm-ms"; GVLK = "NMMKJ-6RK4F-KMJVX-8D9MJ-6MWKP" }
    )

    foreach ($ed in $editions) {
        $licFiles = Get-ChildItem $licDir -Filter $ed.Filter -ErrorAction SilentlyContinue
        if ($licFiles) {
            Write-Host "Installing $($ed.Name) VL licenses..." -ForegroundColor Yellow
            foreach ($f in $licFiles) {
                cscript //nologo "$ospp" /inslic:"$($f.FullName)" | Out-Null
            }

            # Remove any old keys
            $status = cscript //nologo "$ospp" /dstatus 2>&1
            $oldKeys = [regex]::Matches($status, "Last 5 characters of installed product key: (\w+)") |
                ForEach-Object { $_.Groups[1].Value }
            foreach ($k in $oldKeys) {
                Write-Host "Removing old key: ...$k" -ForegroundColor DarkGray
                cscript //nologo "$ospp" /unpkey:$k 2>&1 | Out-Null
            }

            # Install GVLK
            Write-Host "Installing $($ed.Name) GVLK..." -ForegroundColor Yellow
            $keyResult = cscript //nologo "$ospp" /inpkey:$($ed.GVLK) 2>&1 | Out-String
            if ($keyResult -match "successful") {
                Write-Host "VL license ready: $($ed.Name)" -ForegroundColor Green
                return $ed.Name
            }
        }
    }
    return $null
}

function Invoke-Rearm {
    Write-Host "`n=== Rearming Office ===" -ForegroundColor Yellow

    # Step 1: Convert to VL license (remove expired O365 key, install GVLK)
    $edition = Install-VLLicense
    if (-not $edition) {
        Write-Error "No VL license files found. Cannot convert."
        exit 1
    }

    # Step 2: Check if VL install already gave us grace
    $status = cscript //nologo "$ospp" /dstatus 2>&1 | Out-String
    if ($status -match "OOB_GRACE") {
        Write-Host "VL license install started fresh 30-day grace period. No rearm needed." -ForegroundColor Green
        return
    }

    # Step 3: Rearm if still needed
    Write-Host "Rearming $edition VL license..." -ForegroundColor Yellow
    $result = cscript //nologo "$ospp" /rearm 2>&1 | Out-String
    Write-Output $result
    if ($result -match "rearm successful") {
        Write-Host "Rearm successful. 30-day grace period reset. Restart Office apps to take effect." -ForegroundColor Green
    } else {
        # Check one more time — VL key swap may have silently started grace
        $recheck = cscript //nologo "$ospp" /dstatus 2>&1 | Out-String
        if ($recheck -match "OOB_GRACE") {
            Write-Host "Grace period active despite rearm error. Office is functional." -ForegroundColor Green
        } else {
            Write-Error "Rearm failed. Rearm count may be exhausted (max 5)."
        }
    }
}

function Invoke-KMS {
    $vlmcsd = Join-Path $scriptDir "vlmcsd.exe"
    if (-not (Test-Path $vlmcsd)) {
        Write-Error "vlmcsd.exe not found in $scriptDir or Z:\vlmcsd\. Cannot proceed with KMS."
        exit 1
    }

    # Start vlmcsd if not running
    $proc = Get-Process vlmcsd -ErrorAction SilentlyContinue
    if (-not $proc) {
        Write-Host "Starting vlmcsd..." -ForegroundColor Yellow
        Start-Process -FilePath $vlmcsd -WindowStyle Hidden
        Start-Sleep -Seconds 2
        $proc = Get-Process vlmcsd -ErrorAction SilentlyContinue
        if (-not $proc) {
            Write-Error "Failed to start vlmcsd"
            exit 1
        }
        Write-Host "vlmcsd running (PID $($proc.Id))" -ForegroundColor Green
    } else {
        Write-Host "vlmcsd already running (PID $($proc.Id))" -ForegroundColor Green
    }

    # Install VL license and GVLK
    $edition = Install-VLLicense
    if (-not $edition) {
        Write-Error "No VL license files found. Cannot proceed."
        exit 1
    }

    # Set KMS to localhost and activate
    cscript //nologo "$ospp" /sethst:127.0.0.1 | Out-Null
    cscript //nologo "$ospp" /setprt:1688 | Out-Null

    Write-Host "`nActivating..." -ForegroundColor Yellow
    $result = cscript //nologo "$ospp" /act 2>&1 | Out-String
    Write-Output $result

    if ($result -match "product activation successful") {
        Write-Host "KMS activation successful." -ForegroundColor Green
    } else {
        Write-Host "KMS activation failed. Falling back to rearm..." -ForegroundColor Red
        $rearmResult = cscript //nologo "$ospp" /rearm 2>&1 | Out-String
        Write-Output $rearmResult
        if ($rearmResult -match "rearm successful") {
            Write-Host "Rearm successful. 30-day grace. Restart Office apps." -ForegroundColor Green
        } else {
            Write-Error "Both KMS and rearm failed."
        }
    }
}

# Main
if (-not $Rearm -and -not $KMS -and -not $Status) {
    Write-Host "Usage: .\rearm-office.ps1 -Rearm | -KMS | -Status"
    exit 0
}
if ($Status) { Show-Status }
if ($Rearm)  { Invoke-Rearm }
if ($KMS)    { Invoke-KMS }
