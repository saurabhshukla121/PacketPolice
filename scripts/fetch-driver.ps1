# SPDX-License-Identifier: GPL-3.0-only
# Puts Portmaster's signed driver into a folder and checks it. Never loads it.
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$To)
$ErrorActionPreference = 'Stop'
$name = 'portmaster-kext_v2-1-2.sys'
$want = 'F05EBE81E799FD925A143C1CA44761275FEF319C7B63FEFB0C80F24101A6729C'
$url  = "https://updates.safing.io/windows_amd64/kext/$name"
$have = Join-Path $PSScriptRoot "..\spike\driver\$name"
$file = Join-Path $To $name

function Test-Driver($path) {
    if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $want) { return 'its fingerprint is not the published one' }
    $sig = Get-AuthenticodeSignature $path
    if ($sig.Status -ne 'Valid') { return "its signature is $($sig.Status)" }
    if ($sig.SignerCertificate.Subject -notlike 'CN=Microsoft Windows Hardware Compatibility Publisher,*') { return 'Microsoft did not sign it' }
}

$local = (Test-Path $have) -and ((Get-FileHash $have -Algorithm SHA256).Hash -eq $want)
$from = if ($local) { (Resolve-Path $have).Path } else { $url }
if (-not $PSCmdlet.ShouldProcess($file, "Copy the driver from $from")) { return }
Write-Host "Copying the driver from $from"
New-Item -ItemType Directory -Force $To | Out-Null
if ($local) { Copy-Item $have $file -Force }
else {
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    Invoke-WebRequest $url -OutFile $file -UseBasicParsing
}
$problem = Test-Driver $file
if ($problem) {
    Remove-Item $file -Force
    throw "The driver was refused: $problem."
}
Write-Host 'The driver matches the published fingerprint and is signed by Microsoft.'
