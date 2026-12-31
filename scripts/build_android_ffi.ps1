$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$AndroidHome = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { $null }
if (-not $AndroidHome) {
    throw 'ANDROID_HOME or ANDROID_SDK_ROOT must be set.'
}

$NdkRoot = if ($env:ANDROID_NDK_HOME) {
    $env:ANDROID_NDK_HOME
} else {
    $NdkParent = Join-Path $AndroidHome 'ndk'
    if (-not (Test-Path -LiteralPath $NdkParent)) {
        throw "Android NDK not found under $NdkParent"
    }
    Get-ChildItem -LiteralPath $NdkParent -Directory |
        Sort-Object Name -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}

$HostTag = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'windows-arm64' } else { 'windows-x86_64' }
$ToolBin = Join-Path $NdkRoot "toolchains\llvm\prebuilt\$HostTag\bin"
$ReadElf = Join-Path $ToolBin 'llvm-readelf.exe'
$LlvmAr = Join-Path $ToolBin 'llvm-ar.exe'
if (-not (Test-Path -LiteralPath $ReadElf) -or -not (Test-Path -LiteralPath $LlvmAr)) {
    throw "LLVM Android tools not found under $ToolBin"
}

$Targets = @(
    @{ Target = 'aarch64-linux-android'; Abi = 'arm64-v8a' },
    @{ Target = 'x86_64-linux-android'; Abi = 'x86_64' }
)

Push-Location $Root
try {
    foreach ($entry in $Targets) {
        $target = $entry.Target
        $abi = $entry.Abi
        $targetEnv = $target.ToUpperInvariant().Replace('-', '_')
        $ccEnv = $target.Replace('-', '_')
        $clang = Join-Path $ToolBin "$target`21-clang.cmd"
        if (-not (Test-Path -LiteralPath $clang)) {
            throw "Android clang wrapper not found: $clang"
        }

        Set-Item -Path "Env:CARGO_TARGET_${targetEnv}_LINKER" -Value $clang
        Set-Item -Path "Env:CC_$ccEnv" -Value $clang
        Set-Item -Path "Env:AR_$ccEnv" -Value $LlvmAr
        $env:RUSTFLAGS = '-C link-arg=-Wl,-z,max-page-size=16384'

        & cargo build --release -p aropass-ffi --target $target
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for $target"
        }

        $source = Join-Path $Root "target\$target\release\libaropass_ffi.so"
        $destinationDir = Join-Path $Root "android\app\src\main\jniLibs\$abi"
        New-Item -ItemType Directory -Force -Path $destinationDir | Out-Null
        $destination = Join-Path $destinationDir 'libaropass_ffi.so'
        Copy-Item -LiteralPath $source -Destination $destination -Force

        $loadLines = & $ReadElf -l $destination | Select-String '\bLOAD\b'
        if (-not $loadLines) {
            throw "Could not inspect ELF LOAD segments for $destination"
        }
        foreach ($line in $loadLines) {
            $match = [regex]::Match($line.Line, '\s0x([0-9a-fA-F]+)\s*$')
            if (-not $match.Success -or [Convert]::ToUInt64($match.Groups[1].Value, 16) -lt 0x4000) {
                throw "16 KB ELF alignment check failed for $destination`: $($line.Line.Trim())"
            }
        }
        Write-Host "ANDROID_FFI_OK $abi ($destination)"
    }
} finally {
    Pop-Location
}
