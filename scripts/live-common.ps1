# SPDX-License-Identifier: GPL-3.0-only
# Shared by the live checks. Loads the real driver, so get the user's OK first.

# Keeps the rules, so that live-restore.ps1 can bring them back.
function Save-Rules($data) {
    $saved = "$data\before-live-check"
    Remove-Item $saved -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $saved -ErrorAction Stop | Out-Null
    foreach ($name in 'rules.json', 'rules.previous.json', 'fallback.json') {
        if (Test-Path "$data\$name") { Copy-Item "$data\$name" $saved -ErrorAction Stop }
    }
    New-Item "$saved\complete" -ErrorAction Stop | Out-Null
}

function Invoke-LiveCheck([ValidateSet('speed', 'recovery', 'rules', 'blocks')][string]$Check) {
    $dir   = 'C:\Program Files\Tattle'
    $tool  = "$dir\tattle-livecheck.exe"
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
    if (-not $admin) { throw 'Run this as administrator.' }
    if (-not (Test-Path $tool)) { throw 'Not installed for live checks. Run: install-dev.ps1 -LiveCheck' }

    $folder = Join-Path $PSScriptRoot '..\docs\live-results'
    New-Item -ItemType Directory -Force $folder | Out-Null
    $result = Join-Path $folder "$Check-$(Get-Date -Format 'yyyy-MM-dd-HHmmss').txt"
    # Line by line, so that a crash of Windows leaves the lines before it.
    function Add-Line($t) { Add-Content $result ([string]$t) -Encoding UTF8; Write-Host $t }
    function Get-Dumps { @(Get-ChildItem "$env:windir\Minidump" -Filter *.dmp -ErrorAction SilentlyContinue).Count }
    function Get-Warp { "service $((Get-Service CloudflareWARP -ErrorAction SilentlyContinue).Status), adapter $((Get-NetAdapter -Name CloudflareWARP -ErrorAction SilentlyContinue).Status)" }

    $rule = 'Tattle live check'
    $restore = Join-Path $PSScriptRoot 'live-restore.ps1'
    if (Test-Path "$dir\data\before-live-check") { & $restore }   # the last check could not finish
    Save-Rules "$dir\data"

    # Switches the driver off even if this window is closed or hangs.
    $rescue = "Start-Sleep 180; & '$restore'"
    $watchdog = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', "`"$rescue`""
    $ErrorActionPreference = 'Continue'   # an error line must not end the script while the driver is loaded
    $code = 1
    try {
        $start = Get-Date; $dumps = Get-Dumps
        Add-Line "INFO     $Check, $($start.ToString('yyyy-MM-dd HH:mm')), Windows build $([Environment]::OSVersion.Version)"
        Add-Line "INFO     WARP before: $(Get-Warp)"
        if ($Check -eq 'blocks') {   # the control for incoming connections: one program, one port
            New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 47990 `
                -Program "$dir\live\app-one.exe" | Out-Null
        }
        & $tool $Check | ForEach-Object { Add-Line $_ }
        $code = $LASTEXITCODE
        Add-Line "INFO     WARP after: $(Get-Warp)"
        Add-Line "INFO     took $([int]((Get-Date) - $start).TotalSeconds) s, new crash dumps: $((Get-Dumps) - $dumps)"
    } finally {
        & $restore | ForEach-Object { Add-Line "OFF      $_" }
        Add-Line "INFO     firewall rule left: $([bool](Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue))"
        $loaded = [bool](& sc.exe query TattleDriver | Select-String 'STATE\s+:\s+[2-7]\s')
        Add-Line "INFO     driver still loaded: $loaded"
        if (-not $loaded) { Stop-Process -Id $watchdog.Id -Force -ErrorAction SilentlyContinue }
        Add-Line '--- log'
        Get-Content "$dir\state\log.txt" -Tail 80 -ErrorAction SilentlyContinue | ForEach-Object { Add-Line $_ }
    }
    exit $code
}
