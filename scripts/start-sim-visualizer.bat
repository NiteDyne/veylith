@echo off
setlocal
set "BIN_DIR=%~dp0"
set "SIM_EXE=%BIN_DIR%veylith-sim.exe"

if not exist "%SIM_EXE%" (
  if exist "%BIN_DIR%..\target\release\veylith-sim.exe" (
    set "SIM_EXE=%BIN_DIR%..\target\release\veylith-sim.exe"
  ) else (
    echo [ERROR] Missing veylith-sim.exe. Run scripts\package-win64.ps1 or cargo build --release -p veylith-sim.
    pause
    exit /b 1
  )
)

start "Veylith Protocol Simulator" /D "%BIN_DIR%" "%SIM_EXE%" --serve 127.0.0.1:8790
timeout /t 1 /nobreak >nul
start "" "http://127.0.0.1:8790"
