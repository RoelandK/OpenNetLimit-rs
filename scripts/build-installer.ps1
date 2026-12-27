[CmdletBinding()]
param(
    # The staged release package folder that scripts\build-release.ps1 assembles (default: .\dist).
    [string]$SourceDir = '',
    # Where the compiled setup executable and its .sha256 file are written (default: .\artifacts).
    [string]$OutputDir = '',
    # Installer version; defaults to the [workspace.package] version in Cargo.toml.
    [string]$Version = '',
    # Explicit path to ISCC.exe.
    [string]$IsccPath = '',
    # Warn and exit successfully when Inno Setup isn't installed (build-release.ps1 passes this
    # when -RequireInstaller wasn't given, so local ZIP-only builds still work).
    [switch]$Optional
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Get-CargoVersion {
    $cargo = Get-Content -Raw -LiteralPath (Join-Path $root 'Cargo.toml')
    if ($cargo -match '(?ms)^\[workspace\.package\][^\[]*?^\s*version\s*=\s*"([^"]+)"') {
        return $Matches[1]
    }
    throw 'Cargo.toml does not contain a version in [workspace.package].'
}

function Find-Iscc {
    $candidates = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($IsccPath)) {
        $candidates.Add($IsccPath)
    }
    else {
        if (-not [string]::IsNullOrWhiteSpace($env:ISCC)) { $candidates.Add($env:ISCC) }
        $command = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { $candidates.Add($command.Source) }
        $bases = [System.Collections.Generic.List[string]]::new()
        $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
        if ($programFilesX86) { $bases.Add($programFilesX86) }
        if ($env:ProgramFiles) { $bases.Add($env:ProgramFiles) }
        if ($env:LOCALAPPDATA) { $bases.Add((Join-Path $env:LOCALAPPDATA 'Programs')) }
        foreach ($base in $bases) {
            foreach ($product in 'Inno Setup 7', 'Inno Setup 6') {
                $candidates.Add((Join-Path (Join-Path $base $product) 'ISCC.exe'))
            }
        }
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Get-Item -LiteralPath $candidate).FullName
        }
    }
    return $null
}

if ([string]::IsNullOrWhiteSpace($SourceDir)) { $SourceDir = Join-Path $root 'dist' }
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = Join-Path $root 'artifacts' }
$SourceDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceDir)).TrimEnd('\', '/')
$OutputDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)).TrimEnd('\', '/')

$iscc = Find-Iscc
if (-not $iscc) {
    $message = 'Inno Setup (ISCC.exe) was not found. Install Inno Setup 6.3 or newer, or pass -IsccPath.'
    if ($Optional) {
        Write-Warning $message
        return
    }
    throw $message
}

if ([string]::IsNullOrWhiteSpace($Version)) { $Version = Get-CargoVersion }
$Version = $Version.Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') {
    throw "Version '$Version' is not a numeric dot-separated version; Inno Setup's VersionInfoVersion needs one."
}

if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
    throw "The release package folder was not found: $SourceDir. Run scripts\build-release.ps1 first."
}

$required = @(
    'OpenNetLimit.UI.exe',
    'onl.exe',
    'service\OpenNetLimit.Service.exe',
    'service\WinDivert.dll',
    'service\WinDivert64.sys',
    'Install-Service.ps1',
    'Uninstall-Service.ps1'
)
foreach ($relative in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $relative) -PathType Leaf)) {
        throw "Missing $relative in $SourceDir. Run scripts\build-release.ps1 first."
    }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$iss = Join-Path $root 'installer\OpenNetLimit-rs.iss'
Write-Host "Compiling $iss with $iscc"
& $iscc /Q "/DAppVersion=$Version" "/DSourceDir=$SourceDir" "/DOutputDir=$OutputDir" $iss
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup failed to compile the installer (ISCC exit code $LASTEXITCODE)."
}

$setup = Join-Path $OutputDir "OpenNetLimit-rs-$Version-setup.exe"
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) {
    throw "Inno Setup finished but $setup was not produced."
}
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $setup).Hash
[IO.File]::WriteAllText("$setup.sha256", "$hash  $([IO.Path]::GetFileName($setup))`r`n")
Write-Host "Installer ready: $setup"
Write-Host "SHA-256: $hash"
