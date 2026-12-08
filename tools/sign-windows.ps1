# Signs the Windows EXE with YOUR code-signing certificate (Authenticode).
#   tools\sign-windows.bat <certificate.pfx> [file.exe ...]     (no file = every dist\*.exe and release\*.exe)
# The password is asked for (or taken from the WINDOWS_CERT_PASSWORD environment variable).
# Needs signtool.exe from the Windows SDK ("Windows SDK Signing Tools for Desktop Apps").
param(
    [Parameter(Mandatory=$true, Position=0)][string]$Pfx,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Files
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path $Pfx)) { throw "$Pfx not found" }
if (-not $Files -or $Files.Count -eq 0) {
    $Files = @(foreach ($d in 'dist', 'release') { $p = Join-Path $root $d; if (Test-Path $p) { Get-ChildItem $p -Filter 'Tunnelix-*.exe' | ForEach-Object { $_.FullName } } })
}
if ($Files.Count -eq 0) { throw "No EXE found in dist\ or release\" }
$pass = $env:WINDOWS_CERT_PASSWORD
if (-not $pass) { $s = Read-Host "Certificate password" -AsSecureString; $pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) }
$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $signtool) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $signtool) { throw "signtool.exe not found - install the Windows SDK signing tools" }
foreach ($f in $Files) {
    & $signtool sign /f $Pfx /p $pass /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d "Tunnelix" /du "https://github.com/Wolfix-code/Tunnelix" $f
    if ($LASTEXITCODE -ne 0) { throw "signing failed: $f" }
    & $signtool verify /pa $f | Out-Null
    Write-Host "Signed: $f"
}
