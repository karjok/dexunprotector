#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
    for candidate in "$HOME/Android/Sdk/ndk"/* /opt/android-ndk/*; do
        [ -x "$candidate/toolchains/llvm/prebuilt" ] && NDK="$candidate" && break
    done
fi
if [ -z "$NDK" ]; then
    echo "Android NDK not found (set ANDROID_NDK_HOME)" >&2
    exit 1
fi

case "$(uname -s)" in
    Linux)  HOST=linux-x86_64 ;;
    Darwin) HOST=darwin-x86_64 ;;
    *)      HOST=windows-x86_64 ;;
esac

CC="$NDK/toolchains/llvm/prebuilt/$HOST/bin/aarch64-linux-android35-clang"
OUT=src/dexunprotector/runtime/arm64-v8a/capture
mkdir -p "$(dirname "$OUT")"
"$CC" -O2 -static -o "$OUT" src/dexunprotector/runtime/capture.c
"$NDK/toolchains/llvm/prebuilt/$HOST/bin/llvm-strip" --strip-all "$OUT"
chmod 755 "$OUT"
echo "built $OUT"
