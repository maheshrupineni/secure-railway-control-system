#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT_DIR/scripts/build_all.sh"

USE_RENODE=1
RENODE_PORT=3456
HTTP_PORT=8080
MQTT_PORT=8883
EXTRA_ARGS=()

for arg in "$@"; do
  case "$arg" in
    --no-renode) USE_RENODE=0 ;;
    *) EXTRA_ARGS+=("$arg") ;;
  esac
done

# Free any stale Renode or dashboard listeners on default ports before clean start
cleanup_port() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    local pids
    pids="$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
    if [ -n "$pids" ]; then
      echo "Stopping stale process on port $port ($pids)..."
      kill $pids 2>/dev/null || true
      for _ in $(seq 1 15); do
        if [ -z "$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)" ]; then
          return 0
        fi
        sleep 0.2
      done
      kill -9 $pids 2>/dev/null || true
      sleep 0.2
    fi
  fi
}

cleanup_port "$HTTP_PORT"
cleanup_port "$MQTT_PORT"
if [ "$USE_RENODE" -eq 1 ]; then
  cleanup_port "$RENODE_PORT"
fi

RENODE_PID=""
cleanup() {
  if [ -n "$RENODE_PID" ] && kill -0 "$RENODE_PID" 2>/dev/null; then
    echo "Stopping Renode simulation (PID $RENODE_PID)..."
    kill "$RENODE_PID" 2>/dev/null || true
    for _ in $(seq 1 10); do
      if ! kill -0 "$RENODE_PID" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "$RENODE_PID" 2>/dev/null; then
      kill -9 "$RENODE_PID" 2>/dev/null || true
    fi
    wait "$RENODE_PID" 2>/dev/null || true
  fi
  cleanup_port "$RENODE_PORT"
}
trap cleanup EXIT INT TERM

if [ "$USE_RENODE" -eq 1 ] && command -v renode >/dev/null 2>&1; then
  echo "Starting Renode 4-ECU STM32F4 simulation (CANHub + UART bridge :$RENODE_PORT)..."
  (
    cd "$ROOT_DIR"
    exec renode --disable-gui --plain -P -1 \
      -e "\$uart_port=$RENODE_PORT; i @simulation/railway_system.resc; start"
  ) > "$ROOT_DIR/build/renode_demo.log" 2>&1 &
  RENODE_PID=$!
  EXTRA_ARGS+=("--renode-port" "$RENODE_PORT")
fi

echo "Starting Secure Railway Control System Demo..."
echo "Open http://127.0.0.1:$HTTP_PORT in your browser (Ctrl+C to stop)."
python3 "$ROOT_DIR/dashboard/server.py" \
  --build-dir "$ROOT_DIR/build" \
  --http-port "$HTTP_PORT" \
  --mqtt-port "$MQTT_PORT" \
  "${EXTRA_ARGS[@]}"
