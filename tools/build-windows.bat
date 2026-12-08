@echo off
rem Double-click friendly wrapper for tools\build-windows.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1"
pause
