@echo off
setlocal
echo Stopping local Veylith Alpha Testnet processes...

for %%P in (veylith-desktop.exe veylith-explorer.exe veylith-node.exe) do (
  taskkill /F /IM %%P /T >nul 2>&1
  if errorlevel 1 (
    echo   %%P not running
  ) else (
    echo   Stopped %%P
  )
)

echo Done.
