# Sets the app version everywhere (Windows csproj + Android versionName) and bumps Android versionCode by 1.
# Usage (PowerShell):  powershell -ExecutionPolicy Bypass -File tools\set-version.ps1 1.6.0
param([Parameter(Mandatory=$true)][string]$Version)
$ErrorActionPreference = "Stop"
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Version must look like 1.6.0" }
$root = Split-Path -Parent $PSScriptRoot
$cs = [IO.Path]::Combine($root, "desktop", "Directory.Build.props")
$t = [IO.File]::ReadAllText($cs) -replace '<Version>[^<]*</Version>', "<Version>$Version</Version>"
[IO.File]::WriteAllText($cs, $t)
$gr = [IO.Path]::Combine($root, "android", "app", "build.gradle.kts")
$t = [IO.File]::ReadAllText($gr)
$code = [int]([regex]::Match($t, 'versionCode\s*=\s*(\d+)').Groups[1].Value) + 1
$t = $t -replace 'versionCode\s*=\s*\d+', "versionCode = $code" -replace 'versionName\s*=\s*"[^"]*"', "versionName = `"$Version`""
[IO.File]::WriteAllText($gr, $t)
Write-Host "[+] Version $Version  (Android versionCode $code)"
