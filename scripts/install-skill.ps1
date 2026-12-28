[CmdletBinding()]
param(
    [ValidateSet('opencode', 'claude', 'codex', 'agents', 'all')]
    [string[]] $Agent = @('all')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root 'skills\opennetlimit'
if (-not (Test-Path -LiteralPath (Join-Path $source 'SKILL.md') -PathType Leaf)) {
    throw "Missing skills\opennetlimit\SKILL.md next to scripts\."
}

$targets = [ordered]@{
    opencode = Join-Path $env:USERPROFILE '.config\opencode\skills\opennetlimit'
    claude   = Join-Path $env:USERPROFILE '.claude\skills\opennetlimit'
    codex    = Join-Path $env:USERPROFILE '.codex\skills\opennetlimit'
    agents   = Join-Path $env:USERPROFILE '.agents\skills\opennetlimit'
}
$selected = if ($Agent -contains 'all') { @($targets.Keys) } else { $Agent }

foreach ($name in $selected) {
    $target = $targets[$name]
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Copy-Item -LiteralPath (Join-Path $source 'SKILL.md') -Destination (Join-Path $target 'SKILL.md') -Force
    Write-Host "Installed OpenNetLimit skill for $name in $target"
}
