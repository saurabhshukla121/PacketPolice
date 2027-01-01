# SPDX-License-Identifier: GPL-3.0-only
# Development install. Run as administrator. Starts nothing and nothing starts with Windows.
[CmdletBinding(SupportsShouldProcess)]
param([switch]$LiveCheck)   # also installs the live check tool
$ErrorActionPreference = 'Stop'
$dir      = 'C:\Program Files\Tattle'
$built    = Join-Path $PSScriptRoot '..\target\release'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Restore internet (Tattle).lnk'
$services = [ordered]@{
    TattleService = @('tattle-service.exe', 'Tattle filtering', 'Loads the network driver and answers it.')
    TattleGuard   = @('tattle-guard.exe', 'Tattle guard', 'Restores the internet if Tattle filtering fails.')
}
$undo = New-Object System.Collections.Stack

function Test-Entry($name) { Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name" }
function Invoke-Step($what, [scriptblock]$do, [scriptblock]$back) {
    if (-not $PSCmdlet.ShouldProcess($what)) { return }
    Write-Host $what
    if ($back) { $undo.Push($back) }   # first, so a half-finished step is undone too
    & $do
}
function Invoke-Sc { & sc.exe @args | Out-Null; if ($LASTEXITCODE) { throw "sc.exe $($args[0]) $($args[1]) failed with code $LASTEXITCODE" } }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin -and -not $WhatIfPreference) { throw 'Run this as administrator.' }
foreach ($n in 'PortmasterCore', 'PortmasterKext') { if (Test-Entry $n) { throw 'Portmaster is installed. Uninstall it first.' } }
foreach ($n in 'TattleService', 'TattleGuard', 'TattleDriver') { if (Test-Entry $n) { throw "$n already exists. Run uninstall-dev.ps1 first." } }
if (Test-Path $dir) { throw "$dir already exists. Run uninstall-dev.ps1 first." }
$files = @('tattle-service.exe', 'tattle-guard.exe', 'tattle.exe')
if ($LiveCheck) { $files += 'tattle-livecheck.exe' }
foreach ($f in $files) { if (-not (Test-Path (Join-Path $built $f))) { throw "$f is not built. Run: cargo build --release --workspace" } }

try {
    Invoke-Step "Create $dir, with the folders state and data that only Windows and administrators can open" {
        foreach ($f in 'state', 'data') {
            New-Item -ItemType Directory "$dir\$f" -Force | Out-Null
            & icacls.exe "$dir\$f" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE) { throw "icacls failed with code $LASTEXITCODE" }
        }
    } { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($f in $files) { Invoke-Step "Copy $f" { Copy-Item (Join-Path $built $f) $dir } }
    Invoke-Step 'Copy the driver, after checking it' { & "$PSScriptRoot\fetch-driver.ps1" -To "$dir\driver" }
    foreach ($n in $services.Keys) {
        $exe, $title, $about = $services[$n]
        Invoke-Step "Create the service $n (manual start, restarted after 1 second if it crashes)" {
            New-Service -Name $n -BinaryPathName "`"$dir\$exe`"" -DisplayName $title -Description $about -StartupType Manual | Out-Null
            Invoke-Sc failure $n reset= 86400 actions= restart/1000/restart/1000/restart/1000
        } ([scriptblock]::Create("if (Test-Entry '$n') { & sc.exe delete '$n' | Out-Null }"))
    }
    Invoke-Step "Add the Start menu shortcut `"Restore internet (Tattle)`"" {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
        $link.TargetPath = "$env:windir\System32\cmd.exe"
        $link.Arguments = "/c `"`"$dir\tattle-guard.exe`" off & pause`""
        $link.Save()
        $bytes = [IO.File]::ReadAllBytes($shortcut)
        $bytes[0x15] = $bytes[0x15] -bor 0x20   # run as administrator
        [IO.File]::WriteAllBytes($shortcut, $bytes)
    } { Remove-Item $shortcut -Force -ErrorAction SilentlyContinue }
} catch {
    Write-Host "Failed: $($_.Exception.Message) Undoing."
    while ($undo.Count) { & $undo.Pop() }
    throw
}
if (-not $WhatIfPreference) { Write-Host "Installed. Nothing is running. Start with: & '$dir\tattle-guard.exe' on  Rules and history: & '$dir\tattle.exe'" }
