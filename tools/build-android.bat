@echo off
rem Double-click friendly wrapper for tools\build-android.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-android.ps1"
pause
