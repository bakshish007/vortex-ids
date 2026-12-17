@echo off
title AegisCampus IDS — System Launcher
cd /d "%~dp0"

where pythonw >nul 2>&1
if %ERRORLEVEL%==0 (
    start "" pythonw "%~dp0aegis_launcher.py"
) else (
    start "" python "%~dp0aegis_launcher.py"
)
exit /b 0
