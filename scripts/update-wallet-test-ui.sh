#!/usr/bin/env bash
# Copy this UI update to the existing isolated test instance, without a rebuild.
set -euo pipefail
cd "$(dirname "$0")/.."

mapfile -t wallet_test_ids < <(docker ps -q \
  --filter 'label=com.docker.compose.project=bolt12-pay-phoenixd-test' \
  --filter 'label=com.docker.compose.service=pay')
if [[ "${#wallet_test_ids[@]}" != 1 ]]; then
  printf 'Expected exactly one running isolated Phoenixd test UI; found %s.\n' "${#wallet_test_ids[@]}" >&2
  exit 1
fi

for wallet_ui_file in \
  assets/wallet.css \
  assets/wallet.js \
  assets/lightning-backend.js \
  assets/payment-notifications.js \
  assets/i18n/pay.js \
  frontend/admin/index.html \
  frontend/public/index.html; do
  docker cp "app/$wallet_ui_file" "${wallet_test_ids[0]}:/app/$wallet_ui_file"
done

printf 'Test UI updated. Reload http://phoenixd.localhost:8092/pay in your browser.\n'
