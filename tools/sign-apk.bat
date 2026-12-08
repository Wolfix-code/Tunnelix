@echo off
rem Signs Tunnelix APKs with YOUR key (android\keystore\release.jks from tools\new-keystore.bat).
rem Usage: tools\sign-apk.bat                 (all release\*-unsigned.apk)
rem        tools\sign-apk.bat file-unsigned.apk
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sign-apk.ps1" %*
