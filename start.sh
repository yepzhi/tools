#!/usr/bin/env bash
set -euo pipefail

export SOCIAL_ANALYZER_PORT="${SOCIAL_ANALYZER_PORT:-7861}"
export SOCIAL_ANALYZER_URL="http://127.0.0.1:${SOCIAL_ANALYZER_PORT}"
export PORT="${PORT:-7860}"
export HOST="${HOST:-0.0.0.0}"

# Start qeeqbox/social-analyzer on internal port so existing flow keeps working
(
    cd /app/social-analyzer
    HOST=127.0.0.1 PORT="${SOCIAL_ANALYZER_PORT}" exec node app.js --gui --docker
) &
SA_PID=$!

cleanup() {
    kill "${SA_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Start unified Python gateway (Maigret API + Social Analyzer reverse proxy)
exec python3 /app/server.py
