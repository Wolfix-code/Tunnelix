# Signs Tunnelix APKs with YOUR key (android\keystore\release.jks from tools\new-keystore.bat).
#   tools\sign-apk.bat                         signs every release\*-unsigned.apk
#   tools\sign-apk.bat <file-unsigned.apk> ...  signs the given files
# Tunnelix-2.1.0-android-arm64-v8a-unsigned.apk -> Tunnelix-2.1.0-android-arm64-v8a.apk
param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Files)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$props = Join-Path $root 'android\keystore\keystore.properties'
if (-not (Test-Path $props)) { throw "$props not found - create your key first: tools\new-keystore.bat" }
$p = @{}; Get-Content $props | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { $p[$matches[1]] = $matches[2] } }
if (-not $Files -or $Files.Count -eq 0) { $Files = @(Get-ChildItem (Join-Path $root 'release') -Filter '*-unsigned.apk' | ForEach-Object { $_.FullName }) }
if ($Files.Count -eq 0) { throw "No unsigned APK found in release\" }
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$bt = Get-ChildItem (Join-Path $sdk 'build-tools') -Directory | Sort-Object { [version]($_.Name -replace '[^0-9.].*$','') } | Select-Object -Last 1
if (-not $bt) { throw "Android build-tools not found under $sdk (set ANDROID_HOME)" }
$env:STOREPASS = $p['storePassword']; $env:KEYPASS = $p['keyPassword']
foreach ($in in $Files) {
    $out = $in -replace '-unsigned\.apk$', '.apk'; if ($out -eq $in) { $out = $in -replace '\.apk$', '-signed.apk' }
    $tmp = Join-Path $env:TEMP ("tunnelix-align-" + [guid]::NewGuid() + ".apk")
    & (Join-Path $bt.FullName 'zipalign.exe') -f -p 4 $in $tmp
    & (Join-Path $bt.FullName 'apksigner.bat') sign --ks (Join-Path $root ('android\' + $p['storeFile'])) --ks-key-alias $p['keyAlias'] --ks-pass env:STOREPASS --key-pass env:KEYPASS --out $out $tmp
    Remove-Item $tmp -Force
    Write-Host "Signed: $out"
}
& (Join-Path $bt.FullName 'apksigner.bat') verify --print-certs $out
