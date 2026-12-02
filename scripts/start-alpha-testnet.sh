#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for bin in veylith-node veylith-explorer veylith-desktop; do
  if [ ! -x "$BIN_DIR/$bin" ]; then
    echo "[ERROR] Missing executable '$BIN_DIR/$bin'. Build release binaries or extract the full archive first." >&2
    exit 1
  fi
done

DATA_DIR="$BIN_DIR/data"
PID_DIR="$DATA_DIR/pids"
mkdir -p "$DATA_DIR/node1" "$DATA_DIR/node2" "$PID_DIR"

echo "Starting Veylith Alpha Testnet (2 validator nodes, explorer, native wallet app)..."

rm -f "$DATA_DIR/node1.log"
nohup "$BIN_DIR/veylith-node" \
  --mode testnet \
  --bind 127.0.0.1:8787 \
  --p2p-bind 127.0.0.1:9001 \
  --peer 127.0.0.1:9002 \
  --enable-faucet \
  --faucet-cooldown 5 \
  --data-dir "$DATA_DIR/node1" \
  > "$DATA_DIR/node1.log" 2>&1 &
echo $! > "$PID_DIR/node1.pid"

FAUCET_ADDR=""
for _ in $(seq 1 25); do
  if [ -f "$DATA_DIR/node1.log" ]; then
    FAUCET_ADDR="$(grep -m1 '^Faucet Float' "$DATA_DIR/node1.log" | awk '{print $NF}' || true)"
    if [ -n "$FAUCET_ADDR" ]; then
      break
    fi
  fi
  sleep 0.2
done

NODE2_ARGS=(
  --mode testnet
  --bind 127.0.0.1:8788
  --p2p-bind 127.0.0.1:9002
  --peer 127.0.0.1:9001
  --data-dir "$DATA_DIR/node2"
)
if [ -n "$FAUCET_ADDR" ]; then
  NODE2_ARGS+=(--faucet-pubkey "$FAUCET_ADDR")
fi

nohup "$BIN_DIR/veylith-node" \
  "${NODE2_ARGS[@]}" \
  > "$DATA_DIR/node2.log" 2>&1 &
echo $! > "$PID_DIR/node2.pid"
sleep 2

nohup "$BIN_DIR/veylith-explorer" \
  --node 127.0.0.1:8787 \
  --bind 127.0.0.1:8080 \
  > "$DATA_DIR/explorer.log" 2>&1 &
echo $! > "$PID_DIR/explorer.pid"

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
  nohup "$BIN_DIR/veylith-desktop" \
    --node 127.0.0.1:8787 \
    --wallet "$DATA_DIR/wallet.enc.json" \
    > "$DATA_DIR/desktop.log" 2>&1 &
  echo $! > "$PID_DIR/desktop.pid"
else
  echo "Headless environment detected (no DISPLAY or WAYLAND_DISPLAY); skipping veylith-desktop GUI."
fi

echo
echo "Running locally:"
echo "  Node 1 RPC     : http://127.0.0.1:8787/api/state  (P2P 9001, Faucet on)"
echo "  Node 2 RPC     : http://127.0.0.1:8788/api/state  (P2P 9002)"
echo "  Block Explorer : http://127.0.0.1:8080"
echo "  Logs & PIDs    : $DATA_DIR"
echo
echo "Run ./stop-alpha-testnet.sh when finished."
