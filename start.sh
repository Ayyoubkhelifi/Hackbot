#!/usr/bin/env bash
# ==============================================================================
# AegisAI (Hackbot) — Unified Platform Startup Script
# Starts both the FastAPI Backend (:8000) and the React/Vite Frontend (:5173)
# ==============================================================================

set -e

# Terminal colors
CYAN='\033[0;36m'
GREEN='\033[0;32m'
AMBER='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}       🛡️  AegisAI (Hackbot) Security Platform        ${NC}"
echo -e "${CYAN}    Autonomous & Evidence-Gated Bug Hunter Workspace ${NC}"
echo -e "${CYAN}=====================================================${NC}"

# Navigate to script directory (project root)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# 1. Check Python installation
if command -v python3 &>/dev/null; then
    PY_BIN="python3"
elif command -v python &>/dev/null; then
    PY_BIN="python"
else
    echo -e "${RED}[!] Error: Python 3 not found in PATH.${NC}"
    exit 1
fi

# 2. Check Node / npm installation
if ! command -v npm &>/dev/null; then
    echo -e "${RED}[!] Error: npm not found in PATH.${NC}"
    exit 1
fi

echo -e "${GREEN}[*] Found Python: $($PY_BIN --version)${NC}"
echo -e "${GREEN}[*] Found Node: $(node --version)${NC}"

# Cleanup background processes on exit (Ctrl+C / SIGTERM)
cleanup() {
    echo ""
    echo -e "${AMBER}[!] Shutting down AegisAI services...${NC}"
    if [ -n "$BACKEND_PID" ]; then
        kill "$BACKEND_PID" 2>/dev/null || true
    fi
    if [ -n "$FRONTEND_PID" ]; then
        kill "$FRONTEND_PID" 2>/dev/null || true
    fi
    # Windows taskkill fallback for sub-processes
    if [[ "$OSTYPE" == "msys" || "$OSTYPE" == "cygwin" ]]; then
        taskkill //F //IM uvicorn.exe 2>/dev/null || true
        taskkill //F //IM node.exe 2>/dev/null || true
    fi
    echo -e "${GREEN}[✓] Shutdown complete.${NC}"
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

# 3. Start Backend Service (localhost-only by default — it stores unreported
# vulnerabilities. Set HACKBOT_HOST=0.0.0.0 only behind auth + TLS, and always
# set HACKBOT_API_KEY in production; the API enforces X-API-Key when set.)
echo -e "${CYAN}[*] Starting Backend API & Orchestrator (port 8000)...${NC}"
$PY_BIN -m uvicorn backend.app.main:app --host "${HACKBOT_HOST:-127.0.0.1}" --port 8000 --reload &
BACKEND_PID=$!

# Wait briefly for backend to initialize
sleep 2

# 4. Start Frontend Development Server
echo -e "${CYAN}[*] Starting Frontend Vite Dashboard (port 5173)...${NC}"
npm --prefix frontend run dev &
FRONTEND_PID=$!

echo ""
echo -e "${GREEN}=====================================================${NC}"
echo -e "${GREEN}  ✓ AegisAI Workspace is LIVE!                       ${NC}"
echo -e "${GREEN}  - Frontend UI : http://localhost:5173              ${NC}"
echo -e "${GREEN}  - Backend API : http://localhost:8000              ${NC}"
echo -e "${GREEN}  - API Docs    : http://localhost:8000/docs         ${NC}"
echo -e "${GREEN}  - Stream Hub  : http://localhost:8000/api/.../sse  ${NC}"
echo -e "${GREEN}=====================================================${NC}"
echo -e "${AMBER}Press Ctrl+C to safely stop all services.${NC}"
echo ""

# Wait for both processes
wait
