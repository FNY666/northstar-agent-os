#!/usr/bin/env bash
# Typecheck / build the decompile MCP server with the Node 24 toolchain.
#
# The host default is Node 22, but the server requires Node >= 24 (its CLI
# refuses to start on 22 with "decompile requires Node.js >=24.0.0").
# fnm is the version manager used by tools/restart_decompile.sh.
set -uo pipefail
export FNM_DIR="$HOME/.local/share/fnm"
export PATH="$FNM_DIR:$PATH"
eval "$(fnm env --shell bash)"
fnm use 24 >/dev/null 2>&1
cd /home/muse-newapi/platform-improve/work/mcpservers/decompile-src
echo "node: $(node --version)"
if [ "${1:-}" = "--build" ]; then
  npx tsc
else
  npx tsc --noEmit
fi
echo "tsc exit: $?"
