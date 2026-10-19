@echo off
REM ==============================================================================
REM AegisAI (Hackbot) — Unified Platform Startup Script (Windows Batch)
REM Starts both the FastAPI Backend (:8000) and the React/Vite Frontend (:5173)
REM ==============================================================================

echo =====================================================
echo        AegisAI (Hackbot) Security Platform        
echo     Autonomous & Evidence-Gated Bug Hunter Workspace 
echo =====================================================

cd /d "%~dp0"

echo [*] Starting Backend API on 127.0.0.1:8000 (localhost-only; set HACKBOT_HOST only behind auth+TLS, always set HACKBOT_API_KEY in production)...
start "AegisAI Backend (:8000)" cmd /k "python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload"

echo [*] Starting Frontend UI on port 5173...
start "AegisAI Frontend (:5173)" cmd /k "npm --prefix frontend run dev"

echo.
echo =====================================================
echo   AegisAI Workspace is launching!
echo   - Frontend UI : http://localhost:5173
echo   - Backend API : http://localhost:8000
echo   - API Docs    : http://localhost:8000/docs
echo =====================================================
echo.
pause
