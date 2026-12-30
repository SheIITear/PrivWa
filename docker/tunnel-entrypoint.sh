#!/bin/sh
# Free raw-TCP tunnel helper (Pinggy over SSH, no account required).
#
# Forwards the server's single mux port (127.0.0.1:7000 in the shared network
# namespace) to a public tcp://host:port and writes that "host:port" to
# WA_TUNNEL_FILE, which WA.Tunnel polls. Pinggy free sessions expire after
# 60 minutes; when ssh exits the loop reconnects and publishes the new port.
set -u

ENDPOINT_FILE="${WA_TUNNEL_FILE:-/run/wa_tunnel/endpoint}"
TARGET="${WA_TUNNEL_TARGET:-127.0.0.1:7000}"
HOST="${TARGET%:*}"
PORT="${TARGET#*:}"
SSH_PORT="${WA_TUNNEL_SSH_PORT:-443}"
SSH_USER="${WA_TUNNEL_USER:-tcp}"
SSH_SERVER="${WA_TUNNEL_SERVER:-a.pinggy.io}"

mkdir -p "$(dirname "$ENDPOINT_FILE")"
rm -f "$ENDPOINT_FILE"

log() { echo "[tunnel] $*"; }

while true; do
  log "connecting to $SSH_USER@$SSH_SERVER:$SSH_PORT (remote forward 0 -> $HOST:$PORT)"
  rm -f "$ENDPOINT_FILE"

  ssh -n -T \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR \
    -o ServerAliveInterval=30 \
    -o ServerAliveCountMax=3 \
    -o ExitOnForwardFailure=yes \
    -p "$SSH_PORT" \
    -R "0:${HOST}:${PORT}" \
    "${SSH_USER}@${SSH_SERVER}" 2>&1 |
    while IFS= read -r line; do
      line=$(printf '%s\n' "$line" | tr -d '\r')
      log "$line"
      url=$(printf '%s\n' "$line" | sed -n 's|.*\(tcp://[^ ]*\).*|\1|p' | head -n 1)
      if [ -n "$url" ]; then
        hostport=${url#tcp://}
        hostport=${hostport%%/*}
        printf '%s\n' "$hostport" > "${ENDPOINT_FILE}.tmp" &&
          mv "${ENDPOINT_FILE}.tmp" "$ENDPOINT_FILE"
        log "endpoint: $hostport"
      fi
    done

  log "ssh exited; retrying in 2s"
  rm -f "$ENDPOINT_FILE"
  sleep 2
done
