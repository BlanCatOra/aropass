param(
    [switch]$Build
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Version = '1.0.0'
$cargoToml = Join-Path $Root 'Cargo.toml'
if (Test-Path -LiteralPath $cargoToml -PathType Leaf) {
    $inWorkspacePackage = $false
    foreach ($line in Get-Content -LiteralPath $cargoToml) {
        $trimmed = $line.Trim()
        if ($trimmed -eq '[workspace.package]') {
            $inWorkspacePackage = $true
            continue
        }
        if ($inWorkspacePackage) {
            if ($trimmed.StartsWith('[')) { break }
            if ($trimmed -match '^version\s*=\s*"([^"]+)"') {
                $Version = $Matches[1]
                break
            }
        }
    }
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($FilePath)
        try {
            $hash = $sha.ComputeHash($stream)
            return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}
$Dist = Join-Path $Root 'dist'
$PortableName = "aropass-windows-x64-portable-v$Version"
$PortableDir = Join-Path $Dist $PortableName
$ZipPath = Join-Path $Dist "$PortableName.zip"
$SumsPath = Join-Path $Dist 'SHA256SUMS.txt'

if ($Build) {
    Write-Host 'Building release binaries offline...'
    Push-Location $Root
    try {
        & cargo build -p aropass-desktop --release --offline
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build -p aropass-desktop failed with exit code $LASTEXITCODE"
        }
        & cargo build -p aropass-native-host --release --offline
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build -p aropass-native-host failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$desktopExe = Join-Path $Root 'target\release\aropass-desktop.exe'
$nativeHostExe = Join-Path $Root 'target\release\aropass-native-host.exe'
foreach ($exe in @($desktopExe, $nativeHostExe)) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "Missing release binary: $exe. Build it first with -Build or run cargo build --release --offline."
    }
}

$extensionDir = Join-Path $Root 'browser-extension'
$licenseFile = Join-Path $Root 'LICENSE'
$privacyFile = Join-Path $Root 'PRIVACY.md'
$securityFile = Join-Path $Root 'SECURITY.md'
$noticesFile = Join-Path $Root 'THIRD_PARTY_NOTICES.md'
$iconFile = Join-Path $Root 'crates\aropass-desktop\assets\aropass.ico'

foreach ($item in @($extensionDir, $licenseFile, $privacyFile, $securityFile, $noticesFile, $iconFile)) {
    if (-not (Test-Path -LiteralPath $item)) {
        throw "Missing packaging input: $item"
    }
}

New-Item -ItemType Directory -Force -Path $Dist | Out-Null

if (Test-Path -LiteralPath $PortableDir) {
    $resolvedDist = (Resolve-Path -LiteralPath $Dist).Path
    $resolvedPortable = (Resolve-Path -LiteralPath $PortableDir).Path
    if (-not $resolvedPortable.StartsWith($resolvedDist, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove staging folder outside dist: $resolvedPortable"
    }
    Remove-Item -LiteralPath $PortableDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null

Copy-Item -LiteralPath $desktopExe -Destination (Join-Path $PortableDir 'aropass-desktop.exe')
Copy-Item -LiteralPath $nativeHostExe -Destination (Join-Path $PortableDir 'aropass-native-host.exe')
Copy-Item -LiteralPath $extensionDir -Destination (Join-Path $PortableDir 'browser-extension') -Recurse
Copy-Item -LiteralPath $licenseFile -Destination (Join-Path $PortableDir 'LICENSE')
Copy-Item -LiteralPath $privacyFile -Destination (Join-Path $PortableDir 'PRIVACY.md')
Copy-Item -LiteralPath $securityFile -Destination (Join-Path $PortableDir 'SECURITY.md')
Copy-Item -LiteralPath $noticesFile -Destination (Join-Path $PortableDir 'THIRD_PARTY_NOTICES.md')
Copy-Item -LiteralPath $iconFile -Destination (Join-Path $PortableDir 'aropass.ico')

if (Test-Path -LiteralPath $ZipPath) {
    Remove-Item -LiteralPath $ZipPath -Force
}
Write-Host "Compressing $PortableDir ..."
Compress-Archive -Path $PortableDir -DestinationPath $ZipPath -CompressionLevel Optimal -Force

$artifacts = New-Object System.Collections.Generic.List[string]
$zipHash = Get-Sha256Hex -FilePath $ZipPath
$artifacts.Add("$zipHash  $PortableName.zip")

$iscc = $null
$isccCommand = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
if ($isccCommand) {
    $iscc = $isccCommand.Source
} else {
    $candidates = @()
    $x86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    if ($x86) {
        $candidates += (Join-Path $x86 'Inno Setup 6\ISCC.exe')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $iscc = $candidate
            break
        }
    }
}

if ($iscc) {
    Write-Host "Building installer with Inno Setup: $iscc"
    & $iscc (Join-Path $Root 'installer\aropass.iss')
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup failed with exit code $LASTEXITCODE"
    }
    $installer = Join-Path $Root "installer\output\aropass-windows-x64-setup-v$Version.exe"
    if (Test-Path -LiteralPath $installer -PathType Leaf) {
        $setupHash = Get-Sha256Hex -FilePath $installer
        $artifacts.Add("$setupHash  aropass-windows-x64-setup-v$Version.exe")
    }
} else {
    Write-Host 'Inno Setup 6 (ISCC.exe) was not found in PATH or Program Files. Skipping the installer build; the portable ZIP is ready.'
}

Set-Content -LiteralPath $SumsPath -Value $artifacts -Encoding ASCII

Write-Host "Portable folder: $PortableDir"
Write-Host "Portable ZIP:    $ZipPath"
Write-Host "Checksums:       $SumsPath"
