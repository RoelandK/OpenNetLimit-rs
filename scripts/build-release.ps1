[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipDriverDownload,
    # Architecture to build and package: x64 (default) or arm64.
    # arm64 selects the aarch64-pc-windows-msvc target and the WinDivert arm64 folder, but is
    # currently blocked because WinDivert 2.2.2-A ships no ARM64 DLL or driver.
    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',
    # Optional folder holding signed ARM64 WinDivert.dll and WinDivert64.sys when packaging arm64.
    [string]$WinDivertArm64Dir = '',
    # Leaves out the Inno Setup installer (x64 only), for a PC without Inno Setup.
    [switch]$SkipInstaller,
    # Fails when Inno Setup isn't installed instead of only warning when compiling the installer.
    [switch]$RequireInstaller,
    # Explicit path to ISCC.exe.
    [string]$IsccPath = ''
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

function Copy-WinDivertFromFolder([string] $Folder, [string] $TargetDir) {
    foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
        $source = Join-Path $Folder $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Missing $name in $Folder. ARM64 packaging needs signed ARM64 WinDivert.dll and WinDivert64.sys."
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $TargetDir $name) -Force
    }
}

if ($Arch -eq 'arm64') {
    $targetTriple = 'aarch64-pc-windows-msvc'
    $runtimeId = 'win-arm64'
    $windivertArch = 'arm64'
    # The x64 package keeps the dist folder existing workflows expect; arm64 stages separately.
    $dist = Join-Path $root 'dist-arm64'
}
else {
    $targetTriple = ''
    $runtimeId = 'win-x64'
    $windivertArch = 'x64'
    $dist = Join-Path $root 'dist'
}

$version = Get-CargoVersion

# CARGO_TARGET_DIR moves Cargo's output; honour it so -SkipBuild finds the binaries Cargo wrote.
# A target-specific build (arm64) lands under <target dir>\<triple>\release.
$targetRoot = Join-Path $root 'target'
if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    $configuredTarget = $env:CARGO_TARGET_DIR
    if (-not [IO.Path]::IsPathRooted($configuredTarget)) { $configuredTarget = Join-Path $root $configuredTarget }
    $targetRoot = [IO.Path]::GetFullPath($configuredTarget)
}
$release = if ($targetTriple) { Join-Path $targetRoot "$targetTriple\release" } else { Join-Path $targetRoot 'release' }

if (-not $SkipBuild) {
    Push-Location $root
    try {
        if ($targetTriple) {
            $installedTargets = @(& rustup target list --installed 2>$null)
            if ($LASTEXITCODE -ne 0) { throw 'rustup target list failed. Install Rust with rustup or pass -SkipBuild.' }
            if ($installedTargets -notcontains $targetTriple) {
                throw "Rust target $targetTriple is not installed. Run: rustup target add $targetTriple"
            }
            Write-Host "Building workspace for $targetTriple (release)..."
            & cargo build --release --workspace --target $targetTriple
        }
        else {
            Write-Host 'Building workspace (release)...'
            & cargo build --release --workspace
        }
        if ($LASTEXITCODE -ne 0) { throw 'cargo build --release failed.' }
    }
    finally { Pop-Location }
}

foreach ($name in 'onl-service.exe', 'onl.exe', 'onl-ui.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $release $name) -PathType Leaf)) {
        throw "Missing $name in $release. Run a release build for $runtimeId first."
    }
}

try {
    if (Test-Path -LiteralPath $dist) {
        try {
            Remove-Item -LiteralPath $dist -Recurse -Force -ErrorAction Stop
        }
        catch {
            # A shell or Explorer may hold the folder itself open: clear what is inside instead.
            Get-ChildItem -LiteralPath $dist -Force | Remove-Item -Recurse -Force
        }
    }
    $serviceDir = Join-Path $dist 'service'
    if (Test-Path -LiteralPath $serviceDir) { Remove-Item -LiteralPath $serviceDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $serviceDir | Out-Null

    Copy-Item (Join-Path $release 'onl-service.exe') (Join-Path $serviceDir 'OpenNetLimit.Service.exe')
    Copy-Item (Join-Path $release 'onl.exe') (Join-Path $dist 'onl.exe')
    Copy-Item (Join-Path $release 'onl-ui.exe') (Join-Path $dist 'OpenNetLimit.UI.exe')
    Copy-Item (Join-Path $PSScriptRoot 'Install-Service.ps1') $dist
    Copy-Item (Join-Path $PSScriptRoot 'Uninstall-Service.ps1') $dist
    foreach ($doc in 'README.md', 'PORTING.md', 'LICENSE', 'THIRD-PARTY-NOTICES.txt') {
        $path = Join-Path $root $doc
        if (Test-Path -LiteralPath $path) { Copy-Item $path $dist }
    }
    $mcpDoc = Join-Path $root 'docs\mcp.md'
    if (Test-Path -LiteralPath $mcpDoc) { Copy-Item $mcpDoc $dist }
    $skillsDir = Join-Path $root 'skills'
    if (Test-Path -LiteralPath $skillsDir) { Copy-Item -LiteralPath $skillsDir -Destination (Join-Path $dist 'skills') -Recurse }

    $driverPlaced = $false
    if ($Arch -eq 'arm64' -and -not [string]::IsNullOrWhiteSpace($WinDivertArm64Dir)) {
        $arm64Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WinDivertArm64Dir)
        Copy-WinDivertFromFolder $arm64Dir $serviceDir
        $driverPlaced = $true
    }
    elseif (-not $SkipDriverDownload) {
        # WinDivert 2.2.2 (LGPLv3 / dual BSD) ships the signed driver and DLL the service loads.
        # Its archive has only x86 and x64 folders; there are no ARM64 binaries in 2.2.2-A.
        $zip = Join-Path $env:TEMP 'WinDivert-2.2.2-A.zip'
        $extract = Join-Path $env:TEMP ("windivert-" + [guid]::NewGuid().ToString('N'))
        Invoke-WebRequest -Uri 'https://reqrypt.org/download/WinDivert-2.2.2-A.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
        try {
            $archFolder = "\\$windivertArch\\"
            $dll = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'WinDivert.dll' |
                Where-Object { $_.FullName -match $archFolder } | Select-Object -First 1
            $sys = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'WinDivert64.sys' |
                Where-Object { $_.FullName -match $archFolder } | Select-Object -First 1
            if ($null -eq $dll -or $null -eq $sys) {
                if ($Arch -eq 'arm64') {
                    $folders = (Get-ChildItem -LiteralPath $extract -Recurse -Directory |
                        Where-Object { $_.Name -match '^(x86|x64|arm64)$' } |
                        ForEach-Object { $_.Name } | Sort-Object) -join ', '
                    throw "WinDivert 2.2.2-A does not ship ARM64 binaries (archive architecture folders: $folders). ARM64 packaging is blocked until signed ARM64 WinDivert.dll and WinDivert64.sys are available; pass -WinDivertArm64Dir to supply them."
                }
                throw "WinDivert $windivertArch files were not found in the downloaded archive."
            }
            Copy-Item -LiteralPath $dll.FullName (Join-Path $serviceDir 'WinDivert.dll')
            Copy-Item -LiteralPath $sys.FullName (Join-Path $serviceDir 'WinDivert64.sys')
            $driverPlaced = $true
        }
        finally {
            Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if ($Arch -eq 'arm64' -and -not $driverPlaced) {
        throw 'ARM64 packaging needs ARM64 WinDivert.dll and WinDivert64.sys. WinDivert 2.2.2-A has no ARM64 build; pass -WinDivertArm64Dir with signed ARM64 binaries.'
    }

    if ($Arch -eq 'x64' -and -not $SkipInstaller) {
        $installerArgs = @{
            SourceDir = $dist
            OutputDir = (Join-Path $root 'artifacts')
        }
        if ($IsccPath) { $installerArgs.IsccPath = $IsccPath }
        if (-not $RequireInstaller) { $installerArgs.Optional = $true }
        & (Join-Path $PSScriptRoot 'build-installer.ps1') @installerArgs
    }
    elseif ($Arch -eq 'arm64') {
        Write-Host 'The Inno Setup installer is x64-only; skipping it for arm64.'
    }
}
catch {
    if (Test-Path -LiteralPath $dist) { Remove-Item -LiteralPath $dist -Recurse -Force -ErrorAction SilentlyContinue }
    throw
}

Write-Host "Release package ($runtimeId, v$version) ready in $dist"
