#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build-arm64"
TARGET="${1:-linux-gnu}"

case "${TARGET}" in
  native)
    cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DWINDROID_STATIC=ON
    ;;
  linux-gnu)
    cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -G Ninja \
      -DCMAKE_SYSTEM_NAME=Linux \
      -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
      -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
      -DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc \
      -DCMAKE_BUILD_TYPE=Release \
      -DWINDROID_STATIC=ON
    ;;
  android)
    NDK="${ANDROID_NDK_HOME:-/opt/android-ndk}"
    CC_BIN="${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android34-clang"
    CXX_BIN="${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android34-clang++"
    cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}-android" -G Ninja \
      -DCMAKE_SYSTEM_NAME=Android \
      -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
      -DCMAKE_CXX_COMPILER="${CXX_BIN}" \
      -DCMAKE_ASM_COMPILER="${CC_BIN}" \
      -DCMAKE_BUILD_TYPE=Release \
      -DWINDROID_STATIC=OFF
    BUILD_DIR="${BUILD_DIR}-android"
    ;;
  *)
    echo "Usage: $0 [linux-gnu|native|android]"
    exit 1
    ;;
esac

cmake --build "${BUILD_DIR}"
echo "[build] Output binary: ${BUILD_DIR}/ntkernel"
file "${BUILD_DIR}/ntkernel" || true
