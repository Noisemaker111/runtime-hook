# Builds and installs runtime-hook.exe (~/.local/bin) and runtime_hook.dll (~/.local/lib/runtime-hook).
param(
    [string]$Prefix = "$env:USERPROFILE\.local"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $binDir = Join-Path $Prefix "bin"
    $libDir = Join-Path $Prefix "lib\runtime-hook"
    New-Item -ItemType Directory -Force -Path $binDir, $libDir | Out-Null
    & blood build library --emit cdylib --release -o (Join-Path $libDir "runtime_hook.dll")
    if ($LASTEXITCODE -ne 0) { throw "library build failed" }
    & blood build runtime_hook_cli.main --release -o (Join-Path $binDir "runtime-hook.exe")
    if ($LASTEXITCODE -ne 0) { throw "cli build failed" }
    Write-Host "installed $(Join-Path $binDir 'runtime-hook.exe')"
    Write-Host "installed $(Join-Path $libDir 'runtime_hook.dll')"
} finally {
    Pop-Location
}
