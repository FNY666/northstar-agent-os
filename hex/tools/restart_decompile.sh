#!/usr/bin/env bash
# Restart the decompile MCP server over HTTP.
#
# WHY: the server binds one MCP transport to the shared `server` object
# (src/index.ts: `await server.connect(transport)` inside the per-session
# branch). A second client calling initialize() gets:
#   HTTP 500 transport error: Already connected to a transport.
# and DELETE /mcp does not release it. The process must be restarted.
#
# usage: restart_decompile.sh [port]
set -uo pipefail
PORT="${1:-7777}"
BASE=/home/muse-newapi/platform-improve
export FNM_DIR="$HOME/.local/share/fnm"
export PATH="$FNM_DIR:$PATH"
eval "$(fnm env --shell bash)"
fnm use 24 >/dev/null 2>&1

# Match on the port env too: the process cmdline is just "node dist/index.js".
pkill -9 -f "dist/index.js" 2>/dev/null
sleep 2

cd "$BASE/work/mcpservers/decompile-src"
MCP_TRANSPORT=http MCP_HTTP_PORT="$PORT" setsid nohup node dist/index.js \
  > "$BASE/logs/decompile-http.log" 2>&1 < /dev/null &
disown

for _ in $(seq 1 40); do
  sleep 2
  if curl -s -m 5 "http://127.0.0.1:$PORT/healthz" | grep -q '"status":"ok"'; then
    echo "decompile MCP up on :$PORT"
    exit 0
  fi
done
echo "FAILED to start decompile MCP on :$PORT" >&2
tail -20 "$BASE/logs/decompile-http.log" >&2
exit 1
