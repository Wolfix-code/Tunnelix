# Builds the release APKs on Windows -> release\Tunnelix-<ver>-android-<arm64-v8a|armeabi-v7a|universal>.apk
# Needs JDK 17+ (JAVA_HOME, or Android Studio installed) and the Android SDK (ANDROID_HOME, or Android Studio default).
# Usage (PowerShell):  powershell -ExecutionPolicy Bypass -File tools\build-android.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
& "$PSScriptRoot\fetch-deps.ps1"
if (-not $env:JAVA_HOME) {
    $jbr = "$env:ProgramFiles\Android\Android Studio\jbr"
    if (Test-Path "$jbr\bin\java.exe") { $env:JAVA_HOME = $jbr } else { throw "JAVA_HOME is not set (install JDK 17 or Android Studio)" }
}
if (-not $env:ANDROID_HOME) {
    $sdk = "$env:LOCALAPPDATA\Android\Sdk"
    if (Test-Path $sdk) { $env:ANDROID_HOME = $sdk } else { throw "ANDROID_HOME is not set (install Android Studio, or the SDK command-line tools)" }
}
Set-Location "$root\android"
"sdk.dir=" + ($env:ANDROID_HOME -replace '\\', '\\' -replace ':', '\:') | Set-Content -Encoding ASCII local.properties
if (-not (Test-Path "keystore\keystore.properties")) {
    Write-Warning "No android\keystore\keystore.properties -> the APKs will be UNSIGNED. Run tools\new-keystore.bat first."
}
& .\gradlew.bat :app:assembleRelease --console=plain
if ($LASTEXITCODE -ne 0) { throw "Gradle build failed" }
$ver = [regex]::Match((Get-Content app\build.gradle.kts -Raw), 'versionName\s*=\s*"([^"]+)"').Groups[1].Value
New-Item -ItemType Directory -Force "$root\release" | Out-Null
# one APK per CPU type + universal: Tunnelix-<ver>-android-<abi>.apk (or -unsigned.apk without your key)
$n = 0
Get-ChildItem app\build\outputs\apk\release -Filter 'app-*-release*.apk' | ForEach-Object {
    $abi = ($_.Name -replace '^app-', '') -replace '-release.*$', ''
    $out = if ($_.Name -like '*-unsigned.apk') { "Tunnelix-$ver-android-$abi-unsigned.apk" } else { "Tunnelix-$ver-android-$abi.apk" }
    Copy-Item $_.FullName "$root\release\$out" -Force; Write-Host "-> release\$out"; $n++
}
if ($n -eq 0) { throw "No APK found" }
if (-not (Test-Path "keystore\keystore.properties")) { Write-Host "No signing key (tools\new-keystore.bat) -> the APKs are UNSIGNED. Sign them with tools\sign-apk.bat" }
