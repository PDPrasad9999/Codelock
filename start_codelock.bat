@echo off
title CodeLock - Ransomware Detection & Recovery Framework
cd /d "%~dp0"

if not exist ".venv\Scripts\uvicorn.exe" (
  echo Creating Python virtual environment and installing dependencies...
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install -r requirements.txt
)

if not exist "frontend\node_modules" (
  echo Installing frontend dependencies...
  call npm --prefix frontend install
)

echo Starting CodeLock Backend on http://127.0.0.1:8000 ...
start "CodeLock Backend" cmd /k "cd /d ""%~dp0"" && .venv\Scripts\uvicorn.exe backend.main:app --host 127.0.0.1 --port 8000"

echo Waiting for backend server to become ready...
powershell -NoProfile -Command "for($i=0;$i -lt 30;$i++){try{$r=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2; if($r.status -eq 'ok'){Write-Host 'Backend is LIVE!' -ForegroundColor Green; exit 0}}catch{}; Start-Sleep -Milliseconds 500}; Write-Host 'Backend taking longer than expected - check the CodeLock Backend window.' -ForegroundColor Yellow"

echo Starting CodeLock Frontend on http://localhost:5173 ...
start "CodeLock Frontend" cmd /k "cd /d ""%~dp0frontend"" && npm run dev"

timeout /t 3 /nobreak >nul
start http://localhost:5173

echo.
echo CodeLock is running! Keep both terminal windows open while using the app.
