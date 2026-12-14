#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NTKERNEL="${ROOT_DIR}/build-arm64/ntkernel"
GUEST_EXE="${ROOT_DIR}/tests/guest_native_hello/hello_nt.exe"
SANDBOX_DIR="$(mktemp -d)"
trap 'rm -rf "${SANDBOX_DIR}"' EXIT

if [[ ! -x "${NTKERNEL}" ]]; then
  echo "[test] ntkernel binary not found at ${NTKERNEL}. Run scripts/build_arm64.sh first."
  exit 1
fi

if [[ ! -f "${GUEST_EXE}" ]]; then
  bash "${ROOT_DIR}/tests/guest_native_hello/build.sh"
fi

RUNNER=""
if [[ "$(uname -m)" != "aarch64" ]]; then
  if command -v qemu-aarch64-static >/dev/null 2>&1; then
    RUNNER="qemu-aarch64-static"
  elif command -v qemu-aarch64 >/dev/null 2>&1; then
    RUNNER="qemu-aarch64"
  else
    echo "[test] Host is $(uname -m) and qemu-aarch64 is not installed."
    exit 1
  fi
fi

echo "Running winDroid end-to-end test (${RUNNER:-native aarch64})"
${RUNNER} "${NTKERNEL}" --root "${SANDBOX_DIR}" --trace "${GUEST_EXE}"

if [[ "$(uname -m)" == "aarch64" ]]; then
  echo ""
  echo "Native ARM64 detected: also verifying zero-patch --trap=seccomp mode"
  ${RUNNER} "${NTKERNEL}" --root "${SANDBOX_DIR}" --trap=seccomp "${GUEST_EXE}"
fi

echo ""
echo "[test] Verifying sandbox file created by Windows guest:"
cat "${SANDBOX_DIR}/windroid_test.txt"
echo ""
echo "[test] ALL END-TO-END TESTS PASSED!"
