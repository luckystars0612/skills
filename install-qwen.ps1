#Requires -Version 5.1
<#
.SYNOPSIS
    Install every skill in this repo (plus its slash commands) into Qwen Code.
.DESCRIPTION
    Same layout and format as Claude Code, so this only points install.ps1 at
    $env:QWEN_HOME (default: ~\.qwen).
.PARAMETER DryRun
    Show what would happen without changing anything.
#>
[CmdletBinding()]
param([switch]$DryRun)

$ErrorActionPreference = 'Stop'
$saved = $env:CLAUDE_HOME
$savedName = $env:HOST_NAME
try {
    if ($env:QWEN_HOME) { $env:CLAUDE_HOME = $env:QWEN_HOME }
    else { $env:CLAUDE_HOME = Join-Path $HOME '.qwen' }
    $env:HOST_NAME = 'Qwen Code'
    & (Join-Path $PSScriptRoot 'install.ps1') -DryRun:$DryRun
} finally {
    $env:CLAUDE_HOME = $saved
    $env:HOST_NAME = $savedName
}
