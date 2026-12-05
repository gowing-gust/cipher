#!/usr/bin/env sh
# CIPHER setup for macOS/Linux: creates a private virtual environment in .venv
# and installs the exact tested dependency versions. No administrator rights needed.
set -eu
cd "$(dirname "$0")"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
  done
fi
if [ -z "$PY" ]; then
  echo "Python 3.11 or newer is required. Install it from https://www.python.org/downloads/ and run this again." >&2
  exit 1
fi
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "CIPHER needs Python 3.11 or newer; found $("$PY" --version 2>&1)." >&2
  exit 1
fi
if [ "$(id -u)" = "0" ]; then
  echo "Please run setup as your normal user, not root." >&2
  exit 1
fi
echo "Creating virtual environment in .venv ..."
"$PY" -m venv .venv
.venv/bin/python -m pip install --upgrade pip >/dev/null
if [ "${1:-}" = "--dev" ]; then
  .venv/bin/python -m pip install -r requirements-dev.txt
  .venv/bin/python -m playwright install chromium || echo "Note: browser tests need 'python -m playwright install chromium'."
else
  .venv/bin/python -m pip install -r requirements.lock
fi
[ -f cipher.toml ] || cp cipher.example.toml cipher.toml
.venv/bin/python run.py --check
echo
echo "Setup complete. Start CIPHER with:  ./start.sh"
