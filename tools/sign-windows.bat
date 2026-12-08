@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sign-windows.ps1" %*
