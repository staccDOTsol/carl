# package_windows_zip.ps1 — Stage 3 line 49: assemble + verify the Windows x64
# desktop target package (WSL-interop launcher + Linux/musl engine binary).
#
# Usage:
#   powershell.exe -ExecutionPolicy Bypass -File scripts/package_windows_zip.ps1 `
#     -BinPath dist/carl-0.3.2-linux-x64 -Version 0.3.2 -GitRev <rev>
#
# Produces dist/carl-<ver>-windows-x64.zip containing: carl (ELF), carl.cmd,
# SUPPORTED.md, build-info.json — then EXTRACTS to a temp dir and smoke-runs
# `carl.cmd --version` through cmd.exe (real WSL interop) before declaring OK.
param(
  [Parameter(Mandatory=$true)][string]$BinPath,
  [Parameter(Mandatory=$true)][string]$Version,
  [string]$GitRev = "unknown"
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Repo "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null
if (-not (Test-Path $BinPath)) { throw "engine binary not found: $BinPath" }

$BinAbs = (Resolve-Path $BinPath).Path
$BinSha = (Get-FileHash $BinAbs -Algorithm SHA256).Hash.ToLower()

$Stage = Join-Path $env:TEMP "carl-win-x64-stage"
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path $Stage | Out-Null
Copy-Item $BinAbs (Join-Path $Stage "carl")
Copy-Item (Join-Path $Repo "packaging/windows/carl.cmd") $Stage
Copy-Item (Join-Path $Repo "packaging/windows/SUPPORTED.md") $Stage

$BuildInfo = @"
{
  "package": "carl-$Version-windows-x64",
  "kind": "wsl-interop",
  "engine": "linux-x64-musl (static ELF via WSL2 interop; NOT a native Windows build)",
  "engine_sha256": "$BinSha",
  "git_rev": "$GitRev",
  "packed_at": "$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
}
"@
Set-Content -Path (Join-Path $Stage "build-info.json") -Value $BuildInfo -Encoding ascii

$Zip = Join-Path $Dist "carl-$Version-windows-x64.zip"
if (Test-Path $Zip) { Remove-Item -Force $Zip }
Compress-Archive -Path (Join-Path $Stage "*") -DestinationPath $Zip

# --- verification: extract fresh, run launcher through cmd.exe ---------------
$Verify = Join-Path $env:TEMP "carl-win-x64-verify"
if (Test-Path $Verify) { Remove-Item -Recurse -Force $Verify }
New-Item -ItemType Directory -Force -Path $Verify | Out-Null
Expand-Archive -Path $Zip -DestinationPath $Verify
$Cmd = Join-Path $Verify "carl.cmd"
$out = & cmd.exe /c "`"$Cmd`" --version" 2>&1 | Out-String
$rc = $LASTEXITCODE
Write-Host "smoke: carl.cmd --version -> rc=$rc output: $($out.Trim())"
if ($rc -ne 0 -or $out -notmatch "carl\s+$([regex]::Escape($Version))") {
  throw "Windows package smoke test FAILED (rc=$rc): $out"
}
Remove-Item -Recurse -Force $Stage, $Verify

$ZipSha = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLower()
Set-Content -Path "$Zip.sha256" -Value $ZipSha -Encoding ascii
Write-Host "zip:     $Zip"
Write-Host "zipsha:  $ZipSha"
Write-Host "engine:  $BinSha"
Write-Host "PACKAGE_WINDOWS_OK"
