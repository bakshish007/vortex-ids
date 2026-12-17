@echo off
title AegisCampus IDS — Single-System All-in-One Launcher
echo ======================================================================
echo  AegisCampus IDS — Single-System All-in-One Launcher (Zero-Docker)
echo  Problem Statement: CTBF-CS-03
echo ======================================================================
echo.

cd /d "%~dp0"

echo [1/4] Starting Backend API ^& Socket Hub on port 3001...
start "Aegis Backend (Port 3001)" cmd /k "cd /d "%~dp0backend" && npm start"
timeout /t 2 /nobreak >nul

echo [2/4] Starting Next.js SOC Dashboard on port 3000...
start "Aegis SOC Console (Port 3000)" cmd /k "cd /d "%~dp0frontend" && npm run dev"
timeout /t 3 /nobreak >nul

echo [3/4] Starting Edge Sniffer Agent (Single-System Mode)...
start "Aegis Edge Agent (Single-System)" cmd /k "cd /d "%~dp0edge-agent" && python agent.py --single-system"
timeout /t 2 /nobreak >nul

echo [4/4] Launching SOC Console GUI ^& Red-Team Attack GUI...
start "Aegis SOC Desktop GUI" cmd /c "cd /d "%~dp0frontend" && python soc_gui.py --wait-only"
start "Aegis Red-Team GUI" cmd /k "cd /d "%~dp0red-team" && python attacker_gui.py"

echo.
echo ======================================================================
echo  All 4 AegisCampus IDS components launched on this single PC!
echo  1. SOC Console GUI:      Desktop Window Opened (http://localhost:3000)
echo  2. Backend API:          http://localhost:3001
echo  3. Edge Sniffer Agent:   Single-System Mode (NICs + Local Bridge)
echo  4. Red-Team GUI Console: Desktop Window Opened
echo.
echo  Optional CLI Suite: cd red-team ^&^& python simulate-attacks.py --all
echo ======================================================================
pause
