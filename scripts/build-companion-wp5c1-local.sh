#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
signing_home="$project_root/backups/android-companion-test-signing"
published="$project_root/app/frontend/admin/downloads/bolt12-pay-companion.apk"
test_output="$project_root/backups/companion-wp5c1-local/bolt12-pay-companion-wp5c1-local.apk"
sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"

[[ -s "$signing_home/debug.keystore" ]] || {
    echo 'Retained local test signing key is missing; no new signing identity was created.' >&2
    exit 1
}
read -r published_before _ < <(sha256sum "$published")
cd "$project_root/android-companion"
env -u BOLT12_PAY_SIGNING_PROPERTIES ANDROID_USER_HOME="$signing_home" \
    ./gradlew --no-daemon -Pbolt12PayParallelTest=true :app:testDebugUnitTest :app:assembleDebug

candidate="$PWD/app/build/outputs/apk/debug/app-debug.apk"
tools="$sdk_root/build-tools/36.1.0"
"$tools/apksigner" verify "$candidate"
badging="$("$tools/aapt2" dump badging "$candidate")"
[[ "$badging" == *"package: name='com.bolt12pay.companion.test'"* ]] || {
    echo 'Unexpected APK identity; test APK was not copied.' >&2
    exit 1
}
read -r published_after _ < <(sha256sum "$published")
[[ "$published_before" == "$published_after" ]] || {
    echo 'Published APK changed unexpectedly; test APK was not copied.' >&2
    exit 1
}
mkdir -p -- "$(dirname -- "$test_output")"
cp -- "$candidate" "$test_output"
echo "$test_output"
