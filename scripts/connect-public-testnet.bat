@echo off
setlocal

set "BIN_DIR=%~dp0"
if "%BIN_DIR:~-1%"=="\" set "BIN_DIR=%BIN_DIR:~0,-1%"

if not exist "%BIN_DIR%\veylith-desktop.exe" (
  echo [ERROR] Missing executable "%BIN_DIR%\veylith-desktop.exe". Extract the full archive first.
  exit /b 1
)

set "DATA_DIR=%BIN_DIR%\data"
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"

set "TESTNET_RPC=https://rpc.veylith.dev:8787"
echo Launching Veylith Desktop Wallet connected to Public Alpha Testnet (%TESTNET_RPC%)...
echo Block Explorer : https://explorer.veylith.dev/
echo Wallet File    : %DATA_DIR%\public-testnet-wallet.enc.json
echo Note: Public alpha testnet (TLS 1.3 X25519MLKEM768). Testnet VYLT has zero value; do not reuse real passphrases.

start "Veylith Desktop Wallet (Public Alpha Testnet)" "%BIN_DIR%\veylith-desktop.exe" ^
  --node "%TESTNET_RPC%" ^
  --wallet "%DATA_DIR%\public-testnet-wallet.enc.json"
