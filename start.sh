#!/usr/bin/env sh
# Start CIPHER (serves on 127.0.0.1 only). Extra arguments are passed through,
# e.g. ./start.sh --port 9000  or  ./start.sh --dev
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "CIPHER is not set up yet. Run ./setup.sh first." >&2
  exit 1
fi
CONFIG=""
[ -f cipher.toml ] && CONFIG="--config cipher.toml"
# shellcheck disable=SC2086
exec .venv/bin/python run.py $CONFIG "$@"
