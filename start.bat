@echo off
title SecureAuth Server
cd /d "%~dp0"
echo Starting SecureAuth backend server on http://localhost:3000 ...
start "" "http://localhost:3000"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0server.ps1" -Port 3000
pause
