#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT_DIR/scripts/build_all.sh"

echo "=== [1/6] Running C/C++ Unit Tests & ASan/UBSan Fuzzers ==="
ctest --test-dir "$ROOT_DIR/build/host" --output-on-failure

echo "=== [2/6] Running SAST (Clang Static Analyzer + Secret/API Scan) ==="
python3 "$ROOT_DIR/scripts/run_sast.py"

echo "=== [3/6] Running SCA & CycloneDX SBOM Generation ==="
python3 "$ROOT_DIR/scripts/run_sca.py"

echo "=== [4/6] Running Security Regression Tests ==="
python3 "$ROOT_DIR/tests/security/test_security_regression.py"

echo "=== [5/6] Running DAST (Live TLS 1.3 MQTT Broker + Dashboard API) ==="
python3 "$ROOT_DIR/tests/security/test_dast.py"

echo "=== [6/6] Running Renode STM32F4/H7 HIL & E2E Tests ==="
if command -v renode >/dev/null 2>&1; then
  python3 "$ROOT_DIR/tests/renodetests/run_renode_hil.py"
  python3 "$ROOT_DIR/tests/integration/test_full_functional_al.py"
else
  echo "WARNING: Renode is not installed; skipping Renode HIL and full Renode-stack tests."
fi
python3 "$ROOT_DIR/tests/integration/test_system_e2e.py"

echo "ALL VERIFICATION SUITES PASSED."
