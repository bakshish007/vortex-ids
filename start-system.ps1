# AegisCampus IDS — Single-System PowerShell All-in-One Launcher (Zero-Docker)
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host " AegisCampus IDS — Single-System All-in-One Launcher (Zero-Docker)" -ForegroundColor Green
Write-Host " Problem Statement: CTBF-CS-03" -ForegroundColor Yellow
Write-Host "======================================================================" -ForegroundColor Cyan

$WorkspaceRoot = $PSScriptRoot

Write-Host "`n[1/4] Starting Backend API & Socket Hub on port 3001..." -ForegroundColor White
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$WorkspaceRoot\backend'; npm start"
Start-Sleep -Seconds 2

Write-Host "[2/4] Starting Next.js SOC Dashboard on port 3000..." -ForegroundColor White
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$WorkspaceRoot\frontend'; npm run dev"
Start-Sleep -Seconds 3

Write-Host "[3/4] Starting Edge Sniffer Agent (Single-System Mode)..." -ForegroundColor White
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$WorkspaceRoot\edge-agent'; python agent.py --single-system"
Start-Sleep -Seconds 2

Write-Host "[4/4] Launching SOC Console GUI & Red-Team Attack GUI..." -ForegroundColor White
Start-Process powershell -ArgumentList "-Command", "cd '$WorkspaceRoot\frontend'; python soc_gui.py --wait-only" -WindowStyle Hidden
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$WorkspaceRoot\red-team'; python attacker_gui.py"

Write-Host "`nAll 4 AegisCampus IDS components are online on this single PC!" -ForegroundColor Green
Write-Host "1. SOC Console GUI:      Desktop Window Opened (http://localhost:3000)" -ForegroundColor Cyan
Write-Host "2. Backend API:          http://localhost:3001" -ForegroundColor Cyan
Write-Host "3. Edge Sniffer Agent:   Single-System Mode (NICs + Local Bridge)" -ForegroundColor Cyan
Write-Host "4. Red-Team GUI Console: Desktop Window Opened" -ForegroundColor Yellow
