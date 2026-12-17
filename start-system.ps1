# AegisCampus IDS — Unified Single-System Launcher (Zero extra CMD consoles)
$WorkspaceRoot = $PSScriptRoot
$LauncherPy = Join-Path $WorkspaceRoot "aegis_launcher.py"

$pythonw = Get-Command pythonw -ErrorAction SilentlyContinue
if ($pythonw) {
    Start-Process $pythonw.Source -ArgumentList "`"$LauncherPy`"" -WorkingDirectory $WorkspaceRoot
} else {
    Start-Process python -ArgumentList "`"$LauncherPy`"" -WorkingDirectory $WorkspaceRoot -WindowStyle Hidden
}
Write-Host "AEGIS // System Manager launched cleanly (Backend :3001, SOC :3000, Edge Agent :55140, Red Team :3002)." -ForegroundColor Green
