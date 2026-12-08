# Builds the single-file Windows x64 EXE (Avalonia desktop app) -> release\Tunnelix-<ver>-windows-x64.exe
# Needs the .NET 10 SDK: https://dotnet.microsoft.com/download/dotnet/10.0
# Usage (PowerShell):  powershell -ExecutionPolicy Bypass -File tools\build-windows.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
& "$PSScriptRoot\fetch-deps.ps1"
$ver = [regex]::Match((Get-Content "$root\desktop\Directory.Build.props" -Raw), '<Version>([^<]+)</Version>').Groups[1].Value
New-Item -ItemType Directory -Force "$root\release" | Out-Null
$out = Join-Path ([IO.Path]::GetTempPath()) ("tunnelix-win-" + [Guid]::NewGuid())
dotnet publish "$root\desktop\Tunnelix.Desktop\Tunnelix.Desktop.csproj" -c Release -r win-x64 --self-contained `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o $out
if ($LASTEXITCODE -ne 0) { throw "publish failed" }
$dst = "$root\release\Tunnelix-$ver-windows-x64.exe"
Copy-Item "$out\Tunnelix.exe" $dst -Force
Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
# Optional code signing: set TUNNELIX_SIGN=1 and have your certificate installed (or edit the signtool line).
if ($env:TUNNELIX_SIGN -eq "1") {
    signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a $dst
    if ($LASTEXITCODE -ne 0) { throw "signtool failed" }
}
Write-Host "Done -> $dst"
