# SPDX-License-Identifier: GPL-3.0-only
# Undoes what a live check changed: switches Tattle off and brings back the rules from before.
# Does no harm if there is nothing to undo.
param([string]$Dir = 'C:\Program Files\Tattle')
$rules = 'rules.json', 'rules.previous.json', 'fallback.json'
$data  = "$Dir\data"
$saved = "$data\before-live-check"

if (Test-Path "$Dir\tattle-guard.exe") { & "$Dir\tattle-guard.exe" off }
if (Test-Path "$saved\complete") {
    foreach ($name in $rules) {
        if (Test-Path "$saved\$name") { Copy-Item "$saved\$name" "$data\$name" -Force }
        else { Remove-Item "$data\$name" -ErrorAction SilentlyContinue }
    }
}
Remove-Item $saved -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$Dir\live" -Recurse -Force -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'Tattle live check' -ErrorAction SilentlyContinue
