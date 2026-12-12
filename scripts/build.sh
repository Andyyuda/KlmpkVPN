#!/bin/bash
# Build KLMPK VPN — signed release APK
# Butuh: JDK 17 + Android SDK (ANDROID_HOME), tanpa NDK (natives prebuilt)
set -e
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:?Set ANDROID_HOME ke lokasi Android SDK (perlu platform 34)}"
./gradlew --no-daemon -Dorg.gradle.jvmargs="-Xmx1792m -Dfile.encoding=UTF-8" assembleRelease

echo "BUILD-OK"
ls -la app/build/outputs/apk/release/
