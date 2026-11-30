@echo off
setlocal
set "BIN_DIR=%~dp0"

for %%F in (veylith-node.exe veylith-explorer.exe veylith-desktop.exe) do (
  if not exist "%BIN_DIR%%%F" (
    echo [ERROR] Missing "%BIN_DIR%%%F". Rebuild release binaries first.
    pause
    exit /b 1
  )
)

if not exist "%BIN_DIR%data" mkdir "%BIN_DIR%data"

echo Starting Veylith Alpha Testnet (2 validator nodes, explorer, native wallet app)...

start "Veylith Node 1" /D "%BIN_DIR%" "%BIN_DIR%veylith-node.exe" --mode testnet --bind 127.0.0.1:8787 --p2p-bind 127.0.0.1:9001 --peer 127.0.0.1:9002 --enable-faucet --faucet-cooldown 5 --data-dir "%BIN_DIR%data\node1"
timeout /t 1 /nobreak >nul

start "Veylith Node 2" /D "%BIN_DIR%" "%BIN_DIR%veylith-node.exe" --mode testnet --bind 127.0.0.1:8788 --p2p-bind 127.0.0.1:9002 --peer 127.0.0.1:9001 --data-dir "%BIN_DIR%data\node2"
timeout /t 2 /nobreak >nul

start "Veylith Explorer" /D "%BIN_DIR%" "%BIN_DIR%veylith-explorer.exe" --node 127.0.0.1:8787 --bind 127.0.0.1:8080
start "Veylith Desktop Wallet" /D "%BIN_DIR%" "%BIN_DIR%veylith-desktop.exe" --node 127.0.0.1:8787 --wallet "%BIN_DIR%data\wallet.enc.json"

timeout /t 1 /nobreak >nul
start "" "http://127.0.0.1:8080"

echo.
echo Running locally:
echo   Node 1 RPC     : http://127.0.0.1:8787/api/state  (P2P 9001, Faucet on)
echo   Node 2 RPC     : http://127.0.0.1:8788/api/state  (P2P 9002)
echo   Block Explorer : http://127.0.0.1:8080
echo   Desktop Wallet : Native Windows GUI window (veylith-desktop.exe)
echo.
echo Run stop-alpha-testnet.bat when finished.
