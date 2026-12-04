#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
sha256sum \
  boki_cloud_engine.py \
  boki_cloud_cli.py \
  boki-cloud \
  boki-cloud.cmd \
  install/linux.sh \
  install/windows.ps1 \
  install/android-termux.sh \
  mobile/lib/crypto/boki_crypto.dart \
  mobile/lib/services/boki_sync_service.dart \
  mobile/android/app/src/main/kotlin/com/bis3946/boki_cloud_mobile/BokiDocumentsProvider.kt \
  mobile/android/app/src/main/kotlin/com/bis3946/boki_cloud_mobile/MainActivity.kt \
  > SHA256SUMS
echo "Updated SHA256SUMS ($(wc -l < SHA256SUMS) files)"
