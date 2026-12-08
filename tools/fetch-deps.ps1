# Downloads the two third-party binaries that are NOT stored in the source tree:
#   android\app\libs\libv2ray.aar               (AndroidLibXrayLite = Xray-core for Android)
#   desktop\Tunnelix.Desktop\Native\xray\xray.exe.gz  (official Xray-core for Windows x64, gzipped, embedded in the exe)
# Usage (PowerShell):  powershell -ExecutionPolicy Bypass -File tools\fetch-deps.ps1  [-Force]
param([switch]$Force)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Split-Path -Parent $PSScriptRoot
$XrayVer = "v26.11.9"
$AarUrl  = "https://github.com/2dust/AndroidLibXrayLite/releases/download/$XrayVer/libv2ray.aar"
$AarSha  = "cdfef146218233a31a8b52c8b1016557730d3b63fc121d4c84cacea50e669155"
$XrayUrl = "https://github.com/XTLS/Xray-core/releases/download/$XrayVer/Xray-windows-64.zip"
$XraySha = "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("tunnelix-deps-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Force $tmp | Out-Null
try {
    $aar = [IO.Path]::Combine($root, "android", "app", "libs", "libv2ray.aar")
    if ((Test-Path $aar) -and -not $Force) { Write-Host "[=] libv2ray.aar already present" } else {
        Write-Host "[*] Downloading libv2ray.aar ($XrayVer)"
        New-Item -ItemType Directory -Force (Split-Path $aar) | Out-Null
        $f = Join-Path $tmp "libv2ray.aar"
        Invoke-WebRequest -UseBasicParsing $AarUrl -OutFile $f
        if ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $AarSha) { throw "SHA-256 mismatch for libv2ray.aar" }
        Move-Item -Force $f $aar
    }
    $xgz = [IO.Path]::Combine($root, "desktop", "Tunnelix.Desktop", "Native", "xray", "xray.exe.gz")
    if ((Test-Path $xgz) -and -not $Force) { Write-Host "[=] xray.exe.gz already present" } else {
        Write-Host "[*] Downloading Xray-windows-64.zip ($XrayVer)"
        New-Item -ItemType Directory -Force (Split-Path $xgz) | Out-Null
        $zip = Join-Path $tmp "x.zip"; $xd = Join-Path $tmp "x"; $exe = Join-Path $xd "xray.exe"
        Invoke-WebRequest -UseBasicParsing $XrayUrl -OutFile $zip
        Expand-Archive -Force $zip $xd
        if ((Get-FileHash $exe -Algorithm SHA256).Hash.ToLower() -ne $XraySha) { throw "SHA-256 mismatch for xray.exe" }
        $in = [IO.File]::OpenRead($exe)
        $out = [IO.File]::Create($xgz)
        $gz = New-Object IO.Compression.GZipStream($out, [IO.Compression.CompressionLevel]::Optimal)
        $in.CopyTo($gz); $gz.Dispose(); $out.Dispose(); $in.Dispose()
    }
    Write-Host "[+] Dependencies ready"
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
