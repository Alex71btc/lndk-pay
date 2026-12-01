#!/usr/bin/env bash
# Update the existing isolated test app; its data volume and settings are retained.
set -euo pipefail
cd "$(dirname "$0")/.."

mapfile -t wallet_test_ids < <(docker ps -q \
  --filter 'label=com.docker.compose.project=bolt12-pay-phoenixd-test' \
  --filter 'label=com.docker.compose.service=pay')
if [[ "${#wallet_test_ids[@]}" != 1 ]]; then
  printf 'Expected exactly one running isolated test app; found %s.\n' "${#wallet_test_ids[@]}" >&2
  exit 1
fi

tar --exclude='__pycache__' --exclude='*.pyc' -C app -cf - backend assets frontend \
  | docker exec -i "${wallet_test_ids[0]}" tar -xf - -C /app
docker restart "${wallet_test_ids[0]}" >/dev/null
printf 'Test app updated and restarted. Reload http://phoenixd.localhost:8092/pay\n'
