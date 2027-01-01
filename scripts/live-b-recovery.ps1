# SPDX-License-Identifier: GPL-3.0-only
# Live check B: kills and freezes the services on purpose. Takes about a minute.
. "$PSScriptRoot\live-common.ps1"
Invoke-LiveCheck recovery
