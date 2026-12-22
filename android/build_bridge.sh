#!/bin/bash
# Build the Go tun2socks bridge (libsimpleproxy_bridge.so) for all Android ABIs
# and drop them into app/src/main/jniLibs/<abi>/.
#
# Prereqs:
#   - Go 1.27+ at $GOROOT (default: /home/user1/go-sdk)
#   - Android NDK at $NDK   (default: /home/user1/Android/Sdk/ndk/23.1.7779620)
#
# Usage: ./build_bridge.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIDGE_DIR="$SCRIPT_DIR/bridge"          # Go module lives in android/bridge
JNI_LIBS="$SCRIPT_DIR/app/src/main/jniLibs"

# Force our own GOROOT (the ambient env may point at a broken Go install).
export GOROOT="/home/user1/go-sdk"
export PATH="$GOROOT/bin:$PATH"
export GOMODCACHE="${GOMODCACHE:-/home/user1/projects/go/pkg/mod}"
export GOFLAGS="-mod=mod"
export CGO_ENABLED=1
# Use the real go binary directly (a system wrapper may override GOROOT).
GO="$GOROOT/bin/go"

NDK="${NDK:-/home/user1/Android/Sdk/ndk/23.1.7779620}"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

# ABI -> (GOARCH, clang target). Note: android/i386 does NOT support
# -buildmode=c-shared, so the 32-bit x86 ABI is intentionally omitted.
# The reference device (Xiaomi Redmi 5 Plus) is arm64-v8a.
ABIS="arm64-v8a:arm64:aarch64-linux-android24-clang
armeabi-v7a:arm:armv7a-linux-androideabi24-clang
x86_64:amd64:x86_64-linux-android24-clang"

cd "$BRIDGE_DIR"

# Resolve dependencies once.
echo "==> go mod tidy"
"$GO" mod tidy

echo "$ABIS" | while IFS=: read -r abi goarch clang api; do
    [ -z "$abi" ] && continue
    out="$JNI_LIBS/$abi/libsimpleproxy_bridge.so"
    mkdir -p "$(dirname "$out")"
    echo "==> building $abi ($goarch) -> $out"
    GOOS=android GOARCH="$goarch" \
    CC="$TOOLCHAIN/$clang" \
    "$GO" build -buildmode=c-shared -trimpath -ldflags="-s -w" -o "$out" .
done

echo "==> done. Artifacts:"
find "$JNI_LIBS" -name "*.so" -exec ls -la {} \;