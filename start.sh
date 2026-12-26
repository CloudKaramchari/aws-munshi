#!/bin/sh
# Run Munshi without Docker. The first run installs what it needs inside this folder.
#   MONGODB_URI=mongodb://localhost:27017 ./start.sh
#   ./start.sh --demo      sample data, no database
#   ./start.sh --memory    no database yet: choose one on the Settings page
set -e
cd "$(dirname "$0")"

PY=${PYTHON:-python3}
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || { echo "Munshi needs Python 3.10 or newer."; exit 1; }
if [ -f .env ]; then set -a; . ./.env; set +a; fi

if [ ! -x .venv/bin/python ]; then "$PY" -m venv .venv; fi
if ! cmp -s backend/requirements.txt .venv/installed.txt; then
  echo "Installing the server..."
  .venv/bin/pip install -q --disable-pip-version-check -r backend/requirements.txt
  cp backend/requirements.txt .venv/installed.txt
fi
if [ ! -f frontend/dist/index.html ] || [ -n "$(find frontend/src frontend/index.html frontend/package-lock.json -newer frontend/dist/index.html 2>/dev/null | head -n 1)" ]; then
  command -v npm >/dev/null || { echo "Building the dashboard needs Node.js 20 or newer (npm). Install it, or use Docker."; exit 1; }
  echo "Building the dashboard..."
  (cd frontend && npm ci --no-audit --no-fund --silent && npm run build --silent)
fi
cd backend
exec ../.venv/bin/python -m munshi.server "$@"
