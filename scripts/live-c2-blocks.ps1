# SPDX-License-Identifier: GPL-3.0-only
# Live check C2: silent deny, blocks while the service is down, incoming connections. Takes about 90 seconds.
# For 20 seconds of it, only one test program and Windows itself have internet.
. "$PSScriptRoot\live-common.ps1"
Invoke-LiveCheck blocks
