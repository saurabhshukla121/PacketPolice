# SPDX-License-Identifier: GPL-3.0-only
# Live check C1: whether rules and names work. Takes about a minute.
. "$PSScriptRoot\live-common.ps1"
Invoke-LiveCheck rules
