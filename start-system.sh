#!/usr/bin/env bash
# ==============================================================================
# AegisCampus IDS — Single-System All-in-One Launcher (Linux / Raspberry Pi)
# ==============================================================================

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
echo "======================================================================"
echo " AegisCampus IDS — Single-System All-in-One Launcher (Zero-Docker)"
echo " Problem Statement: CTBF-CS-03"
echo "======================================================================"

echo "[1/4] Starting Backend API in background on port 3001..."
cd "$DIR/backend"
npm start &
BACKEND_PID=$!
sleep 2

echo "[2/4] Starting Next.js SOC Frontend on port 3000..."
cd "$DIR/frontend"
npm run dev &
FRONTEND_PID=$!
sleep 3

echo "[3/4] Starting Edge Agent in Single-System Mode..."
cd "$DIR/edge-agent"
python3 agent.py --single-system &
AGENT_PID=$!
sleep 2

echo "[4/4] Starting SOC Console Desktop GUI & Red-Team GUI (if display available)..."
GUI_PID=""
SOC_GUI_PID=""
if [ -n "${DISPLAY:-}" ]; then
  cd "$DIR/frontend"
  python3 soc_gui.py --wait-only &
  SOC_GUI_PID=$!
  cd "$DIR/red-team"
  python3 attacker_gui.py &
  GUI_PID=$!
else
  echo "    (No DISPLAY detected — run CLI instead: cd red-team && python3 simulate-attacks.py --all)"
fi

echo ""
echo "All services online on this single machine!"
echo "SOC Console GUI:      http://localhost:3000 (Desktop Window)"
echo "Backend API:          http://localhost:3001"
echo "Edge Agent:           Single-System Mode (PID $AGENT_PID)"
echo "CLI Attack Suite:     cd red-team && python3 simulate-attacks.py --all"
echo ""
echo "Press Ctrl+C to stop all services."

trap "kill $BACKEND_PID $FRONTEND_PID $AGENT_PID $GUI_PID $SOC_GUI_PID 2>/dev/null; exit" SIGINT SIGTERM
wait
