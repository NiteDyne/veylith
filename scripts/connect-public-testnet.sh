#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -x "$BIN_DIR/veylith-desktop" ]; then
  echo "[ERROR] Missing executable '$BIN_DIR/veylith-desktop'. Extract the full archive first." >&2
  exit 1
fi

DATA_DIR="$BIN_DIR/data"
mkdir -p "$DATA_DIR"

TESTNET_RPC="https://rpc.veylith.dev:8787"
echo "Launching Veylith Desktop Wallet connected to Public Alpha Testnet ($TESTNET_RPC)..."
echo "  Block Explorer : https://explorer.veylith.dev/"
echo "  Wallet File    : $DATA_DIR/public-testnet-wallet.enc.json"
echo "  Note: Public alpha testnet (TLS 1.3 X25519MLKEM768). Testnet VYLT has zero value; do not reuse real passphrases."

exec "$BIN_DIR/veylith-desktop" \
  --node "$TESTNET_RPC" \
  --wallet "$DATA_DIR/public-testnet-wallet.enc.json"
