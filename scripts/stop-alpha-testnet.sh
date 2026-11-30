#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_DIR="$BIN_DIR/data/pids"

echo "Stopping local Veylith Alpha Testnet processes..."

if [ ! -d "$PID_DIR" ]; then
  echo "  No PID directory found ($PID_DIR)"
  echo "Done."
  exit 0
fi

for pid_file in "$PID_DIR"/*.pid; do
  [ -e "$pid_file" ] || continue
  name="$(basename "$pid_file" .pid)"
  pid="$(tr -d '[:space:]' < "$pid_file" || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.2
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
    echo "  Stopped $name (pid $pid)"
  else
    echo "  $name not running"
  fi
  rm -f "$pid_file"
done

echo "Done."
