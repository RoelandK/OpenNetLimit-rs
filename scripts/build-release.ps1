[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipDriverDownload
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'

if (-not $SkipBuild) {
    Push-Location $root
    try {
        & cargo build --release --workspace
        if ($LASTEXITCODE -ne 0) { throw 'cargo build --release failed.' }
    }
    finally { Pop-Location }
}

$release = Join-Path $root 'target\release'
foreach ($name in 'onl-service.exe', 'onl.exe', 'onl-ui.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $release $name) -PathType Leaf)) {
        throw "Missing $name in target\release. Run a release build first."
    }
}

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

if (-not $SkipDriverDownload) {
    # WinDivert 2.2.2 (LGPLv3 / dual BSD) ships the signed driver and DLL the service loads.
    $zip = Join-Path $env:TEMP 'WinDivert-2.2.2-A.zip'
    $extract = Join-Path $env:TEMP ("windivert-" + [guid]::NewGuid().ToString('N'))
    Invoke-WebRequest -Uri 'https://reqrypt.org/download/WinDivert-2.2.2-A.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
    try {
        $dll = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'WinDivert.dll' |
            Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
        $sys = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'WinDivert64.sys' | Select-Object -First 1
        if ($null -eq $dll -or $null -eq $sys) {
            throw 'WinDivert x64 files were not found in the downloaded archive.'
        }
        Copy-Item -LiteralPath $dll.FullName (Join-Path $serviceDir 'WinDivert.dll')
        Copy-Item -LiteralPath $sys.FullName (Join-Path $serviceDir 'WinDivert64.sys')
    }
    finally {
        Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Release package ready in $dist"
