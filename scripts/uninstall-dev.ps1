# SPDX-License-Identifier: GPL-3.0-only
# Removes the development install completely. Run as administrator.
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$dir      = 'C:\Program Files\Tattle'
$guard    = "$dir\tattle-guard.exe"
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Restore internet (Tattle).lnk'
$entries  = 'TattleService', 'TattleGuard', 'TattleDriver'

function Test-Entry($name) { Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name" }
# The id of our filters' provider, as in crates/tattle-win/src/wfp.rs.
function Test-Filters { [bool](& netsh.exe wfp show filters file=- | Select-String '507b7bc8-b3b5-4b36-9ffd-24509c020248' -Quiet) }
function Test-DriverLoaded { [bool](& sc.exe query TattleDriver | Select-String 'STATE\s+:\s+[2-7]\s') }
function Invoke-Step($what, [scriptblock]$do) {
    if (-not $PSCmdlet.ShouldProcess($what)) { return }
    Write-Host $what
    & $do
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin -and -not $WhatIfPreference) { throw 'Run this as administrator.' }

Invoke-Step 'Switch Tattle off and remove the driver' {
    if (Test-Path $guard) {
        & $guard off
        # A service that had to be ended by force may need a second round.
        if ($LASTEXITCODE -or (Test-DriverLoaded)) { Start-Sleep 2; & $guard off }
    }
    if (Test-DriverLoaded) { throw 'The driver is still loaded, so nothing was deleted. Restart the PC and run this again.' }
}
foreach ($n in $entries) {
    Invoke-Step "Delete the entry $n" { if (Test-Entry $n) { & sc.exe delete $n | Out-Null } }
}
Invoke-Step "Delete $dir, with your rules and history" {
    for ($i = 0; (Test-Path $dir) -and $i -lt 20; $i++) {   # Windows may hold the programs for a moment
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $dir) { Start-Sleep -Milliseconds 250 }
    }
}
Invoke-Step 'Delete the Start menu shortcut' { if (Test-Path $shortcut) { Remove-Item $shortcut -Force } }
# Not Remove-Item: it wants write access to all of HKLM\SOFTWARE, which can be refused even to administrators.
Invoke-Step 'Delete HKLM\SOFTWARE\Tattle' { if (Test-Path HKLM:\SOFTWARE\Tattle) { & reg.exe delete HKLM\SOFTWARE\Tattle /f | Out-Null } }

if (-not $WhatIfPreference) {
    $left = @($entries | Where-Object { Test-Entry $_ }) + @($dir, $shortcut, 'HKLM:\SOFTWARE\Tattle' | Where-Object { Test-Path $_ })
    if (Test-Filters) { $left += 'blocks in Windows, until the PC restarts' }
    if ($left) { Write-Host "Left behind: $($left -join ', ')"; exit 1 }
    Write-Host 'Removed. Nothing is left behind.'
}
