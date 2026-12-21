#!/usr/bin/env sh
set -eu

APP_DATA_DIR="${APP_DATA_DIR:-/data}"
DEFAULTS_DIR="/app/defaults"
export APP_CONFIG_PATH="${APP_CONFIG_PATH:-${APP_DATA_DIR}/config.json}"

mkdir -p "${APP_DATA_DIR}"
mkdir -p "${APP_DATA_DIR}/config"

copy_if_missing() {
  src="$1"
  dst="$2"

  if [ -f "$src" ] && [ ! -f "$dst" ]; then
    cp "$src" "$dst"
    echo "Initialized $(basename "$dst") from defaults"
  fi
}

# Main runtime config
copy_if_missing "${DEFAULTS_DIR}/config.runtime.default.json" "${APP_DATA_DIR}/config.runtime.default.json"

# Nested config defaults
copy_if_missing "${DEFAULTS_DIR}/config/secrets.default.json" "${APP_DATA_DIR}/config/secrets.default.json"

python - "${DEFAULTS_DIR}/config.default.json" <<'PYTHON'
import sys

from backend.config import initialize_backend_lifecycle

initialize_backend_lifecycle(sys.argv[1])
PYTHON

if [ "${BOLT12_PAY_INITIAL_PASSWORD+x}" = x ]; then
  python - <<'PYTHON'
import os

from backend.config import initialize_ui_password

legacy_password = os.getenv("PAY_UI_PASSWORD", "").strip()
initialize_ui_password(legacy_password or os.environ["BOLT12_PAY_INITIAL_PASSWORD"])
PYTHON
  unset BOLT12_PAY_INITIAL_PASSWORD
fi

# Bound ASGI WebSocket ingress for all launches; configuration can be enabled
# or withdrawn without restarting the web service. No capability access logs.
export BOLT12_PAY_SHARED_RELAY_BOUNDED=1
exec uvicorn backend.app:app --host 0.0.0.0 --port 8081 --no-proxy-headers \
  --ws websockets --ws-max-size 1048576 --ws-max-queue 1 --ws-per-message-deflate false \
  --log-level info --no-access-log
