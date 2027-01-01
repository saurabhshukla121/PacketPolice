# THROWAWAY SPIKE: run as administrator. Writes everything to spike\result.txt.
# Loads Portmaster's signed driver for under a minute, then removes it.
param([switch]$CheckOnly)   # inspect the driver file only, never load it
$ErrorActionPreference = 'Stop'
$sys  = Join-Path $PSScriptRoot 'driver\portmaster-kext_v2-1-2.sys'
$exe  = Join-Path $PSScriptRoot 'kext-test\target\release\kexttest.exe'
$log  = Join-Path $PSScriptRoot 'result.txt'
$want = 'F05EBE81E799FD925A143C1CA44761275FEF319C7B63FEFB0C80F24101A6729C'
$out  = New-Object System.Collections.Generic.List[string]
function Add-Line($t) { $out.Add([string]$t); Write-Host $t }
function Get-Dumps { @(Get-ChildItem "$env:windir\Minidump" -Filter *.dmp -ErrorAction SilentlyContinue).Count }
function Get-Warp { $s = Get-Service CloudflareWARP -ErrorAction SilentlyContinue; $a = Get-NetAdapter -Name CloudflareWARP -ErrorAction SilentlyContinue; "service $($s.Status), adapter $($a.Status)" }
try {
    $hash = (Get-FileHash $sys -Algorithm SHA256).Hash
    if ($hash -ne $want) { throw "driver fingerprint does not match: $hash" }
    Add-Line 'PASS     driver fingerprint matches the published one'
    $sig = Get-AuthenticodeSignature $sys
    if ($sig.Status -ne 'Valid') { throw "driver signature is $($sig.Status)" }
    Add-Line "INFO     signed by $($sig.SignerCertificate.Subject)"
    $eku = $sig.SignerCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
    Add-Line "INFO     certificate purposes: $(($eku.EnhancedKeyUsages | ForEach-Object Value) -join ', ')"
    if ($CheckOnly) { return }

    $pol = & citool.exe -lp -json | Out-String
    foreach ($p in @{ audit = '784C4414-79F4-4C32-A6A5-F0FB42A51D0D'; enforce = '8F9CB695-5D48-48D6-A329-7202B44607E3' }.GetEnumerator()) {
        $m = ($pol | ConvertFrom-Json).Policies | Where-Object { $_.PolicyID -match $p.Value }
        Add-Line "INFO     Windows driver policy ($($p.Key)): present=$([bool]$m) enforced=$($m.IsEnforced) authorized=$($m.IsAuthorized)"
    }
    $start = Get-Date; $dumps = Get-Dumps
    Add-Line "INFO     WARP before: $(Get-Warp)"
    $ErrorActionPreference = 'Continue'   # an error line must not abort while the driver is loaded
    & $exe run $sys 2>&1 | ForEach-Object { Add-Line $_ }
    Add-Line "INFO     WARP after: $(Get-Warp)"
    Add-Line "INFO     took $([int]((Get-Date) - $start).TotalSeconds) s, new crash dumps: $((Get-Dumps) - $dumps)"
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3076, 3077; StartTime = $start } -ErrorAction SilentlyContinue | Where-Object Message -match 'portmaster')
    Add-Line "INFO     driver policy warnings or blocks: $($ev.Count) $(($ev | ForEach-Object Id) -join ',')"
} catch { Add-Line "FAILED   $($_.Exception.Message)" }
finally {
    if (-not $CheckOnly) {
        if (Get-Service PortmasterKext -ErrorAction SilentlyContinue) { & $exe off 2>&1 | ForEach-Object { Add-Line $_ } }
        Add-Line "INFO     driver still installed: $([bool](Get-Service PortmasterKext -ErrorAction SilentlyContinue))"
    }
    $out | Set-Content $log -Encoding UTF8
}
